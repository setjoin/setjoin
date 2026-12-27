//! SPF publication preflight (RFC 7208 §§4.6.4, 5.1, 5.5). Inspect every
//! mechanism, including unreachable ones, using trusted DNS evidence. This
//! deliberately conservative profile requires an explicit all in every record.
//! A redirect alongside all is inert (§6.1). No DNS, publication or sender
//! authentication takes place here.
//!
//! Serialize checks and trusted events for one provisioned domain generation.
//! Preserve stops, floors, time and unexpired job keys across restarts.
#![forbid(unsafe_code)]

use crate::dkim_key_length_floor_guard::Scope;
pub use crate::spf_eval_depth_guard::{DnsOutcome, MAX_DNS_LOOKUPS, MAX_VOID_LOOKUPS};
use crate::spf_ptr_lookup_ban_guard as syntax;
pub use crate::spf_ptr_lookup_ban_guard::{Binding, MAX_MECHANISMS, MAX_RECORD_BYTES};
pub use crate::spf_redirect_loop_guard::Verdict;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::{collections::BTreeSet, net::IpAddr};

const MAX_REPLAYS: usize = 1024;

/// Ordered by severity. Quarantine applies only to the current check.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum State {
    Active,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    InvalidDigest,
    Expired,
    Replay,
    Capacity,
    RecordTooLong,
    TooManyMechanisms,
    InvalidRecord,
    PtrForbidden,
    WeakAll,
    LookupLimit,
    VoidLimit,
    InvalidEvidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_record_bytes: usize,
    pub max_mechanisms: usize,
    /// Whole-tree limit, including MX address queries. Zero prohibits DNS work.
    pub max_dns_lookups: u8,
    /// Zero prohibits any NXDOMAIN or empty answer.
    pub max_void_lookups: u8,
    /// The allowlist applies only to all. Pass is never available.
    pub allow_fail: bool,
    pub allow_soft_fail: bool,
    pub allow_neutral: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_record_bytes: MAX_RECORD_BYTES,
            max_mechanisms: MAX_MECHANISMS,
            max_dns_lookups: MAX_DNS_LOOKUPS,
            max_void_lookups: MAX_VOID_LOOKUPS,
            allow_fail: true,
            allow_soft_fail: true,
            allow_neutral: false,
        }
    }
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if !(1..=MAX_RECORD_BYTES).contains(&self.max_record_bytes)
            || !(1..=MAX_MECHANISMS).contains(&self.max_mechanisms)
            || self.max_dns_lookups > MAX_DNS_LOOKUPS
            || self.max_void_lookups > MAX_VOID_LOOKUPS
            || !(self.allow_fail || self.allow_soft_fail || self.allow_neutral)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_record_bytes: self.max_record_bytes.min(live.max_record_bytes),
            max_mechanisms: self.max_mechanisms.min(live.max_mechanisms),
            max_dns_lookups: self.max_dns_lookups.min(live.max_dns_lookups),
            max_void_lookups: self.max_void_lookups.min(live.max_void_lookups),
            allow_fail: self.allow_fail && live.allow_fail,
            allow_soft_fail: self.allow_soft_fail && live.allow_soft_fail,
            allow_neutral: self.allow_neutral && live.allow_neutral,
        }
        .validate()
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

/// One uniquely selected TXT RR, concatenated without changing whitespace.
/// Supply one result per a, mx, exists or include in source order, including
/// cache hits. The trusted resolver binds results to the exact operands.
#[derive(Clone, Copy)]
pub struct Record<'a> {
    pub txt: &'a [u8],
    pub lookups: &'a [Lookup<'a>],
}

#[derive(Clone, Copy)]
pub enum Lookup<'a> {
    /// A or exists, or a void MX answer.
    Result(DnsOutcome),
    /// Successful MX RRset and all corresponding address query outcomes.
    Mx(&'a [DnsOutcome]),
    /// Exactly one usable child policy. A void include is always invalid.
    Include(Record<'a>),
}

/// Trusted job identity and exclusive Unix deadline, immutable across retries.
/// The producer binds the job to the exact record, evidence and domain.
pub struct Request<'a> {
    pub binding: Binding,
    pub evaluation_sha256: [u8; 32],
    pub expires_at: i64,
    pub record: Record<'a>,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    /// Root mechanism count and fallback, followed by whole-tree totals.
    pub mechanisms: usize,
    pub all: Verdict,
    pub dns_lookups: u8,
    pub void_lookups: u8,
}

// Security column of admin-identity's private roles::PERM_CLASSES. Include
// shared grants, but never accept an unknown or mixed-class permission set.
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

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: bool,
) -> Result<(), Denial> {
    // Scope, permissions and OU reach are aggregates across assignments.
    if admin_scope != Some(tenant)
        || roles != 1
        || !unconfined
        || global_any
        || classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains("mail.security")
        || permissions.contains("users.impersonate")
        || permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<(), Denial> {
    // Includes sealed user.domain_id() == Some(tenant) and a nonzero session.
    Scope::require_direct_user(user, tenant).map_err(|_| Denial::Forbidden)?;
    if user.user() != admin.actor() || user.generation() != admin.generation() {
        return Err(Denial::Forbidden);
    }
    require_security(
        tenant,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        admin.permissions(),
        admin.global_any(&crate::MAIL_SECURITY),
    )
}

type Key = CtOutput<Sha256>;

pub struct SpfPtrDeprecatedBanGuard {
    binding: Binding,
    terminal: State,
    held_floor: Policy,
    last_now: i64,
    replays: Vec<(Key, i64)>,
}

impl SpfPtrDeprecatedBanGuard {
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: State::Active,
            held_floor: policy.validate()?,
            last_now: 0,
            replays: Vec::new(),
        })
    }

    /// Deliver trusted stops independently of job availability and time.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let strongest = self.terminal.max(state);
        let reason = match strongest {
            State::Active | State::Quarantined => return Ok(()),
            State::Disabled => Denial::Disabled,
            State::Revoked => Denial::Revoked,
            State::Compromised => Denial::Compromised,
            State::Locked => Denial::Locked,
            State::Immutable => Denial::Immutable,
            State::LegalHold => Denial::LegalHold,
        };
        self.terminal = strongest;
        Err(reason)
    }

    /// Supply fresh authority evidence and trusted UTC Unix seconds. Requires
    /// one tenant-scoped, unconfined security role granting mail.security.
    pub fn check(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        request: Request<'_>,
        now: i64,
    ) -> Result<Summary, Denial> {
        self.check_with(live, request, now, |tenant| authorize(tenant, user, admin))
    }

    fn check_with(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Summary, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.state)?;
        authorize(self.binding.tenant_id)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        // Commit valid authority evidence even on a failed record check.
        self.held_floor = floor;
        self.last_now = now;
        self.replays.retain(|(_, expiry)| *expiry > now);

        let key = Key::new(request.evaluation_sha256.into());
        if key == Key::new(Default::default()) {
            return Err(Denial::InvalidDigest);
        }
        if request.expires_at <= now || jiff::Timestamp::from_second(request.expires_at).is_err() {
            return Err(Denial::Expired);
        }
        if self.replays.iter().any(|(prior, _)| prior == &key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push((key, request.expires_at));

        let mut budget = Budget {
            policy: floor,
            dns: 0,
            voids: 0,
        };
        let (mechanisms, all) = budget.inspect(self.binding, request.record, now)?;
        Ok(Summary {
            mechanisms,
            all,
            dns_lookups: budget.dns,
            void_lookups: budget.voids,
        })
    }
}

struct Budget {
    policy: Policy,
    dns: u8,
    voids: u8,
}

impl Budget {
    // Charge every term before descending into any include. Even adversarial
    // evidence cannot recurse beyond MAX_DNS_LOOKUPS edges. This local cap
    // also charges MX address follow-ups, stricter than RFC 7208 §4.6.4.
    fn charge(&mut self, count: usize) -> Result<(), Denial> {
        self.dns = u8::try_from(count)
            .ok()
            .and_then(|n| self.dns.checked_add(n))
            .filter(|&n| n <= self.policy.max_dns_lookups)
            .ok_or(Denial::LookupLimit)?;
        Ok(())
    }

    fn outcome(&mut self, outcome: DnsOutcome) -> Result<(), Denial> {
        match outcome {
            DnsOutcome::Answer => Ok(()),
            DnsOutcome::NxDomain | DnsOutcome::NoData => {
                self.voids = self
                    .voids
                    .checked_add(1)
                    .filter(|&n| n <= self.policy.max_void_lookups)
                    .ok_or(Denial::VoidLimit)?;
                Ok(())
            }
            DnsOutcome::TemporaryFailure | DnsOutcome::InvalidPolicy => {
                Err(Denial::InvalidEvidence)
            }
        }
    }

    fn inspect(
        &mut self,
        binding: Binding,
        record: Record<'_>,
        now: i64,
    ) -> Result<(usize, Verdict), Denial> {
        let (parsed, terms) = parse(binding, record.txt, self.policy, now)?;
        let all = match parsed.all {
            Some(Verdict::Fail) if self.policy.allow_fail => Verdict::Fail,
            Some(Verdict::SoftFail) if self.policy.allow_soft_fail => Verdict::SoftFail,
            Some(Verdict::Neutral) if self.policy.allow_neutral => Verdict::Neutral,
            _ => return Err(Denial::WeakAll),
        };
        self.charge(terms.len())?;
        if record.lookups.len() != terms.len() {
            return Err(Denial::InvalidEvidence);
        }
        for (term, &lookup) in terms.into_iter().zip(record.lookups) {
            match (term, lookup) {
                (Term::Address, Lookup::Result(result)) => self.outcome(result)?,
                (
                    Term::Mx,
                    Lookup::Result(result @ (DnsOutcome::NoData | DnsOutcome::NxDomain)),
                ) => {
                    self.outcome(result)?;
                }
                (Term::Mx, Lookup::Mx(addresses)) if !addresses.is_empty() => {
                    self.charge(addresses.len())?;
                    for &outcome in addresses {
                        self.outcome(outcome)?;
                    }
                }
                (Term::Include, Lookup::Include(child)) => {
                    self.inspect(binding, child, now)?;
                }
                _ => return Err(Denial::InvalidEvidence),
            }
        }
        Ok((parsed.mechanisms, all))
    }
}

// Use the existing literal-only parser for the entire RR, including ignored
// modifiers, printable ASCII, DNS label and url::Host::parse checks. Its
// ordered AllFloor cannot represent a disjoint allowlist, so check all here.
fn parse(
    binding: Binding,
    txt: &[u8],
    floor: Policy,
    now: i64,
) -> Result<(syntax::Summary, Vec<Term>), Denial> {
    if txt.len() > floor.max_record_bytes {
        return Err(Denial::RecordTooLong);
    }
    // Check canonical IP families before the parser classifies DNS hosts.
    let terms = dns_terms(txt, floor.max_mechanisms)?;
    let policy = syntax::Policy {
        all_floor: syntax::AllFloor::Any,
        max_mechanisms: floor.max_mechanisms,
        max_record_bytes: floor.max_record_bytes,
    };
    let mut parser =
        syntax::SpfPtrLookupBanGuard::new(binding, policy).map_err(|_| Denial::InvalidPolicy)?;
    let parsed = parser
        .check(
            syntax::Live {
                binding,
                state: syntax::State::Active,
                policy,
            },
            syntax::TxtAnswer {
                binding,
                records: &[txt],
            },
            now,
        )
        .map_err(|reason| match reason {
            syntax::Denial::PtrForbidden => Denial::PtrForbidden,
            syntax::Denial::TooManyMechanisms => Denial::TooManyMechanisms,
            syntax::Denial::Capacity => Denial::Capacity,
            _ => Denial::InvalidRecord,
        })?;
    Ok((parsed, terms))
}

enum Term {
    Address,
    Mx,
    Include,
}

/// Project DNS work from the bounded RR. Never retain operands or trust
/// the projection until the full syntax check succeeds.
fn dns_terms(txt: &[u8], limit: usize) -> Result<Vec<Term>, Denial> {
    let text = std::str::from_utf8(txt).map_err(|_| Denial::InvalidRecord)?;
    let mut terms = Vec::new();
    for token in text
        .split(' ')
        .skip(1)
        .filter(|s| !s.is_empty() && !s.contains('='))
    {
        let body = token.strip_prefix(['+', '-', '~', '?']).unwrap_or(token);
        let head = body.split_once('/').map_or(body, |(h, _)| h);
        let (key, arg) = head.split_once(':').unwrap_or((head, ""));
        let term = if key.eq_ignore_ascii_case("a") || key.eq_ignore_ascii_case("exists") {
            Term::Address
        } else if key.eq_ignore_ascii_case("mx") {
            Term::Mx
        } else if key.eq_ignore_ascii_case("include") {
            Term::Include
        } else if key.eq_ignore_ascii_case("ptr") {
            return Err(Denial::PtrForbidden);
        } else if key.eq_ignore_ascii_case("ip6") {
            // Do not admit IPv4-mapped operands under the IPv6 prefix rules.
            let ip = arg.parse::<IpAddr>().map_err(|_| Denial::InvalidRecord)?;
            if !ip.to_canonical().is_ipv6() {
                return Err(Denial::InvalidRecord);
            }
            continue;
        } else if key.eq_ignore_ascii_case("ip4") || key.eq_ignore_ascii_case("all") {
            continue;
        } else {
            return Err(Denial::InvalidRecord);
        };
        if terms.len() >= limit {
            return Err(Denial::TooManyMechanisms);
        }
        terms.try_reserve(1).map_err(|_| Denial::Capacity)?;
        terms.push(term);
    }
    Ok(terms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use DnsOutcome::{Answer, NoData, NxDomain};
    use SpfPtrDeprecatedBanGuard as Guard;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        domain_id: 11,
        generation: Generation(2),
    };
    const GOOD: Record<'static> = Record {
        txt: b"v=spf1 -all",
        lookups: &[],
    };

    fn live(policy: Policy) -> Live {
        Live {
            binding: BINDING,
            state: State::Active,
            policy,
        }
    }

    fn request(key: u8, record: Record<'_>) -> Request<'_> {
        Request {
            binding: BINDING,
            evaluation_sha256: [key; 32],
            expires_at: 100,
            record,
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    fn check(txt: &[u8], lookups: &[Lookup<'_>]) -> Result<Summary, Denial> {
        let policy = Policy::default();
        Guard::new(BINDING, policy)?.check_with(
            live(policy),
            request(1, Record { txt, lookups }),
            0,
            allow,
        )
    }

    #[test]
    fn binding_precedes_observation_and_masks_every_latch() -> Result<(), Denial> {
        let policy = Policy::default();
        for invalid in [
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
            assert!(matches!(Guard::new(invalid, policy), Err(InvalidBinding)));
        }
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                domain_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(3),
                ..BINDING
            },
        ] {
            let mut guard = Guard::new(BINDING, policy)?;
            for state in [State::Quarantined, State::LegalHold] {
                let stop = Live {
                    state,
                    ..live(policy)
                };
                let other = Request {
                    binding: foreign,
                    ..request(1, GOOD)
                };
                assert_eq!(
                    guard.check_with(stop, other, -1, allow),
                    Err(InvalidBinding)
                );
                assert_eq!(
                    guard.check_with(
                        Live {
                            binding: foreign,
                            ..stop
                        },
                        request(1, GOOD),
                        -1,
                        allow
                    ),
                    Err(InvalidBinding)
                );
            }
            guard.observe(BINDING, State::Active)?;
            assert_eq!(guard.observe(BINDING, State::Compromised), Err(Compromised));
            assert_eq!(
                guard.observe(foreign, State::LegalHold),
                Err(InvalidBinding)
            );
            let other = Request {
                binding: foreign,
                ..request(1, GOOD)
            };
            assert_eq!(
                guard.check_with(live(policy), other, 0, allow),
                Err(InvalidBinding)
            );
            assert_eq!(guard.observe(BINDING, State::Active), Err(Compromised));
        }
        Ok(())
    }

    #[test]
    fn clockless_stops_escalate_and_precede_authorization() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::default())?;
        let invalid = Policy {
            max_mechanisms: 0,
            ..Policy::default()
        };
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            let stop = Live {
                state,
                ..live(invalid)
            };
            assert_eq!(
                guard.check_with(stop, request(0, GOOD), -1, |_| Err(Forbidden)),
                Err(reason)
            );
            assert_eq!(guard.observe(BINDING, State::Disabled), Err(reason));
            assert_eq!(guard.observe(BINDING, State::Active), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn authorization_masks_transient_and_input_errors() -> Result<(), Denial> {
        let policy = Policy::default();
        let mut guard = Guard::new(BINDING, policy)?;
        let invalid = Policy {
            max_dns_lookups: 11,
            ..policy
        };
        let quarantine = Live {
            state: State::Quarantined,
            ..live(invalid)
        };
        let bad = Record {
            txt: &[0; MAX_RECORD_BYTES + 1],
            lookups: &[],
        };
        for snapshot in [quarantine, live(invalid), live(policy)] {
            for now in [-1, 99] {
                assert_eq!(
                    guard.check_with(snapshot, request(1, bad), now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(
            guard.check_with(quarantine, request(1, bad), -1, allow),
            Err(Quarantined)
        );
        assert!(guard
            .check_with(live(policy), request(1, GOOD), 0, allow)
            .is_ok());
        Ok(())
    }

    #[test]
    fn stale_looser_policy_cannot_restore_any_limit_after_a_failed_check() -> Result<(), Denial> {
        let loose = Policy {
            allow_neutral: true,
            ..Policy::default()
        };
        let mut guard = Guard::new(BINDING, loose)?;
        let tight = Policy {
            max_record_bytes: 20,
            max_mechanisms: 3,
            max_dns_lookups: 1,
            max_void_lookups: 0,
            allow_soft_fail: false,
            allow_neutral: false,
            ..loose
        };
        let ptr = Record {
            txt: b"v=spf1 ptr -all",
            ..GOOD
        };
        assert_eq!(
            guard.check_with(live(tight), request(1, ptr), 5, allow),
            Err(PtrForbidden)
        );
        assert_eq!(
            guard.check_with(live(loose), request(2, GOOD), 4, allow),
            Err(ClockRegression)
        );
        for (key, txt, lookups, reason) in [
            (2, "v=spf1 ~all", &[][..], WeakAll),
            (3, "v=spf1 ?all", &[], WeakAll),
            (4, "v=spf1 -all          ", &[], RecordTooLong),
            (5, "v=spf1 a a a -all", &[], TooManyMechanisms),
            (6, "v=spf1 a a -all", &[], LookupLimit),
            (7, "v=spf1 a -all", &[Lookup::Result(NoData)], VoidLimit),
        ] {
            let record = Record {
                txt: txt.as_bytes(),
                lookups,
            };
            assert_eq!(
                guard.check_with(live(loose), request(key, record), 5, allow),
                Err(reason)
            );
        }
        assert_eq!(guard.held_floor, tight);
        assert!(guard
            .check_with(live(loose), request(8, GOOD), 5, allow)
            .is_ok());
        Ok(())
    }

    #[test]
    fn invalid_and_disjoint_updates_cannot_advance_time_or_evict_keys() -> Result<(), Denial> {
        let policy = Policy::default();
        let hard = Policy {
            allow_soft_fail: false,
            ..policy
        };
        let soft = Policy {
            allow_fail: false,
            max_mechanisms: 1,
            ..policy
        };
        let mut guard = Guard::new(BINDING, policy)?;
        assert!(guard
            .check_with(live(hard), request(1, GOOD), 3, allow)
            .is_ok());
        assert!(soft.validate().is_ok());
        for invalid in [
            soft,
            Policy {
                allow_fail: false,
                ..hard
            },
            Policy {
                max_record_bytes: usize::MAX,
                ..policy
            },
            Policy {
                max_mechanisms: 0,
                ..policy
            },
            Policy {
                max_mechanisms: MAX_MECHANISMS + 1,
                ..policy
            },
            Policy {
                max_dns_lookups: 11,
                ..policy
            },
            Policy {
                max_void_lookups: 3,
                ..policy
            },
        ] {
            assert_eq!(
                guard.check_with(live(invalid), request(2, GOOD), 100, allow),
                Err(InvalidPolicy)
            );
        }
        let tight = Policy {
            max_mechanisms: 1,
            ..policy
        };
        for (now, reason) in [
            (-1, InvalidClock),
            (i64::MAX, InvalidClock),
            (2, ClockRegression),
        ] {
            assert_eq!(
                guard.check_with(live(tight), request(2, GOOD), now, allow),
                Err(reason)
            );
        }
        assert_eq!(
            (guard.held_floor, guard.last_now, guard.replays.len()),
            (hard, 3, 1)
        );
        assert_eq!(
            guard.check_with(live(policy), request(1, GOOD), 3, allow),
            Err(Replay)
        );
        assert!(guard
            .check_with(live(policy), request(2, GOOD), 3, allow)
            .is_ok());
        Ok(())
    }

    #[test]
    fn replay_is_per_job_and_reclaimed_at_exclusive_expiry() -> Result<(), Denial> {
        let policy = Policy::default();
        let mut guard = Guard::new(BINDING, policy)?;
        let snapshot = live(policy);
        assert_eq!(
            guard.check_with(snapshot, request(0, GOOD), 0, allow),
            Err(InvalidDigest)
        );
        for expires_at in [0, i64::MAX] {
            let bad = Request {
                expires_at,
                ..request(1, GOOD)
            };
            assert_eq!(guard.check_with(snapshot, bad, 0, allow), Err(Expired));
        }
        let bad = Record {
            txt: b"v=spf1 +all",
            ..GOOD
        };
        let first = Request {
            expires_at: 2,
            ..request(1, bad)
        };
        assert_eq!(guard.check_with(snapshot, first, 0, allow), Err(WeakAll));
        assert_eq!(
            guard.check_with(snapshot, request(1, GOOD), 1, allow),
            Err(Replay)
        );
        assert!(guard
            .check_with(snapshot, request(2, GOOD), 1, allow)
            .is_ok());
        assert!(guard
            .check_with(snapshot, request(1, GOOD), 2, allow)
            .is_ok());
        assert_eq!(
            guard.check_with(snapshot, request(2, GOOD), 2, allow),
            Err(Replay)
        );
        assert_eq!(guard.replays.len(), 2);
        Ok(())
    }

    #[test]
    fn full_cache_never_evicts_a_live_job_to_make_room() -> Result<(), Denial> {
        let policy = Policy::default();
        let mut guard = Guard::new(BINDING, policy)?;
        let snapshot = live(policy);
        for index in 1..=MAX_REPLAYS {
            let mut job = request(1, GOOD);
            job.evaluation_sha256 = {
                use sha2::Digest;
                Sha256::digest(index.to_be_bytes()).into()
            };
            job.expires_at = 1;
            assert!(guard.check_with(snapshot, job, 0, allow).is_ok());
        }
        assert_eq!(
            guard.check_with(snapshot, request(2, GOOD), 0, allow),
            Err(Capacity)
        );
        assert_eq!(guard.replays.len(), MAX_REPLAYS);
        assert!(guard
            .check_with(snapshot, request(2, GOOD), 1, allow)
            .is_ok());
        assert_eq!(guard.replays.len(), 1);
        Ok(())
    }

    #[test]
    fn rejects_weak_fallback_and_ptr_in_any_position() -> Result<(), Denial> {
        for txt in [
            "v=spf1 ALL",
            "v=spf1 +All",
            "v=spf1 ?all",
            "v=spf1 mx",
            "v=spf1 redirect=a.example",
        ] {
            assert_eq!(check(txt.as_bytes(), &[]), Err(WeakAll));
        }
        for qualifier in ["", "+", "-", "~", "?"] {
            for ptr in ["ptr", "PtR:private.example."] {
                let text = format!("v=spf1 -all {qualifier}{ptr}");
                assert_eq!(check(text.as_bytes(), &[]), Err(PtrForbidden));
            }
        }
        let neutral = Policy {
            allow_neutral: true,
            ..Policy::default()
        };
        let mut guard = Guard::new(BINDING, neutral)?;
        let try_record = |guard: &mut Guard, key, txt| {
            guard.check_with(
                live(neutral),
                request(key, Record { txt, ..GOOD }),
                0,
                allow,
            )
        };
        assert_eq!(
            try_record(&mut guard, 1, b"v=spf1 ?all")?.all,
            Verdict::Neutral
        );
        assert_eq!(try_record(&mut guard, 2, b"v=spf1 +all"), Err(WeakAll));
        assert_eq!(try_record(&mut guard, 3, b"v=spf1 all"), Err(WeakAll));
        Ok(())
    }

    #[test]
    fn whole_tree_counts_and_diagnostics_omit_private_material() -> Result<(), Denial> {
        let child = Record {
            txt: b"v=spf1 exists:ptr.example -all",
            lookups: &[Lookup::Result(NoData)],
        };
        let txt = b"V=SPF1 +A/24//64 mx:mx.example ?INCLUDE:_spf.example. \
                    ip4:192.0.2.1 ip6:2001:db8::1 ~ALL exp=private.example x=ptr";
        let summary = check(
            txt,
            &[
                Lookup::Result(Answer),
                Lookup::Mx(&[Answer, NxDomain]),
                Lookup::Include(child),
            ],
        )?;
        assert_eq!(
            summary,
            Summary {
                mechanisms: 6,
                all: Verdict::SoftFail,
                dns_lookups: 6,
                void_lookups: 2,
            }
        );
        let failure = check(
            b"v=spf1 include:private.example -all",
            &[Lookup::Include(Record {
                txt: b"v=spf1 ptr:private.example -all",
                ..GOOD
            })],
        );
        assert_eq!(failure, Err(PtrForbidden));
        let diagnostics = format!("{summary:?} {failure:?}");
        for private in ["private", "example", "192.0.2", "2001:db8", "spf1", "_spf"] {
            assert!(!diagnostics.contains(private));
        }
        Ok(())
    }

    #[test]
    fn exact_dns_and_void_limits_span_includes_and_mx() -> Result<(), Denial> {
        let txt = b"v=spf1 a a a a a a a a a a -all";
        assert_eq!(check(txt, &[Lookup::Result(Answer); 10])?.dns_lookups, 10);
        assert_eq!(
            check(b"v=spf1 a a a a a a a a a a a -all", &[]),
            Err(LookupLimit)
        );
        let parent = b"v=spf1 mx include:_spf.example -all";
        let child = Record {
            txt,
            lookups: &[Lookup::Result(Answer); 10],
        };
        assert_eq!(
            check(parent, &[Lookup::Mx(&[Answer]), Lookup::Include(child)]),
            Err(LookupLimit)
        );
        let child = Record {
            txt: b"v=spf1 a -all",
            lookups: &[Lookup::Result(NoData)],
        };
        assert_eq!(
            check(parent, &[Lookup::Mx(&[NxDomain]), Lookup::Include(child)])?.void_lookups,
            2
        );
        assert_eq!(
            check(
                parent,
                &[Lookup::Mx(&[NxDomain, NoData]), Lookup::Include(child)]
            ),
            Err(VoidLimit)
        );
        assert_eq!(
            check(b"v=spf1 mx -all", &[Lookup::Mx(&[Answer; 10])]),
            Err(LookupLimit)
        );
        Ok(())
    }

    #[test]
    fn omitted_extra_or_incompatible_evidence_fails_closed() {
        for (txt, lookup) in [
            ("v=spf1 -all", Lookup::Result(Answer)),
            (
                "v=spf1 a -all",
                Lookup::Result(DnsOutcome::TemporaryFailure),
            ),
            ("v=spf1 a -all", Lookup::Result(DnsOutcome::InvalidPolicy)),
            ("v=spf1 mx -all", Lookup::Result(Answer)),
            ("v=spf1 mx -all", Lookup::Mx(&[])),
            ("v=spf1 include:x.example -all", Lookup::Result(NoData)),
            ("v=spf1 exists:x.example -all", Lookup::Include(GOOD)),
        ] {
            assert_eq!(check(txt.as_bytes(), &[lookup]), Err(InvalidEvidence));
        }
        assert_eq!(check(b"v=spf1 a -all", &[]), Err(InvalidEvidence));
    }

    #[test]
    fn rejects_invisible_bytes_and_malformed_operands_before_evidence() {
        for c in (0u8..=31).chain(127..=159).map(char::from).chain([
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            let text = format!("v=spf1 -all x={c}");
            assert_eq!(check(text.as_bytes(), &[]), Err(InvalidRecord));
        }
        for term in [
            "exists:%{p}.example",
            "mx:127.1",
            "a:bad..example",
            "ip4:-0.0",
            "ip6:::ffff:192.0.2.1",
            "++all",
            "+all",
            "ptr=x.example",
        ] {
            let text = format!("v=spf1 {term} -all");
            assert_eq!(check(text.as_bytes(), &[]), Err(InvalidRecord));
        }
        let max = format!("v=spf1 {}-all", "ip4:192.0.2.1 ".repeat(MAX_MECHANISMS - 1));
        assert!(check(max.as_bytes(), &[]).is_ok());
        assert_eq!(
            check(format!("{max} a").as_bytes(), &[]),
            Err(TooManyMechanisms)
        );
        assert_eq!(
            check(&[b' '; MAX_RECORD_BYTES + 1], &[]),
            Err(RecordTooLong)
        );
    }

    #[test]
    fn only_one_local_unconfined_security_assignment_qualifies() {
        let classes = BTreeSet::from([String::from("security")]);
        let mixed = BTreeSet::from([String::from("security"), String::from("audit")]);
        let perms = BTreeSet::from([String::from("mail.security")]);
        let good = Some(&classes);
        let check = |scope, roles, unconfined, sod, permissions: &BTreeSet<String>, global| {
            require_security(7, scope, roles, unconfined, sod, permissions, global)
        };
        assert_eq!(check(Some(7), 1, true, good, &perms, false), Ok(()));
        for (scope, roles, unconfined, sod, global) in [
            (None, 1, true, good, false),
            (Some(8), 1, true, good, false),
            (Some(7), 0, true, good, false),
            (Some(7), 2, true, good, false),
            (Some(7), 1, false, good, false),
            (Some(7), 1, true, None, false),
            (Some(7), 1, true, Some(&mixed), false),
            (Some(7), 1, true, good, true),
        ] {
            assert_eq!(
                check(scope, roles, unconfined, sod, &perms, global),
                Err(Forbidden)
            );
        }
        assert_eq!(
            check(Some(7), 1, true, good, &BTreeSet::new(), false),
            Err(Forbidden)
        );
        for extra in [
            "users.impersonate",
            "domains.write",
            "audit.read",
            "mail.security.extra",
        ] {
            let mut invalid = perms.clone();
            invalid.insert(extra.into());
            assert_eq!(
                check(Some(7), 1, true, good, &invalid, false),
                Err(Forbidden)
            );
        }
        let all = SECURITY_PERMISSIONS
            .iter()
            .map(|&p| String::from(p))
            .collect();
        assert_eq!(check(Some(7), 1, true, good, &all, false), Ok(()));
    }

    #[test]
    fn permission_subset_tracks_the_security_column() -> Result<(), &'static str> {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .ok_or("missing catalog")?;
        let (table, _) = source.split_once("];").ok_or("missing end")?;
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .filter_map(|(key, _)| key.split('"').nth(1))
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
        Ok(())
    }
}
