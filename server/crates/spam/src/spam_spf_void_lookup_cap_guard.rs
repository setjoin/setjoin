//! RFC 7208 §4.6.4. Serialize one guard per receiving tenant and policy
//! generation. The host supplies fresh authority, time, and a unique trusted
//! evaluation receipt bound to the transaction. Preserve history on restart.
//!
//! Start after root TXT selection. Charge every reached term before resolution,
//! including cache hits and all descendants of includes and redirects. The
//! evaluator owns SPF syntax, expansion, traversal and matching. Initial TXT,
//! all, ip4, ip6 and exp do not count. Require finish before using any verdict.
//! A successful budget check alone never authenticates a sender.
#![forbid(unsafe_code)]

#[doc(hidden)]
pub use crate::spam_spf_helo_align_guard::Access;
pub use crate::spam_spf_helo_align_guard::{Binding, Generation, Status};
use std::net::IpAddr;

pub const MAX_DNS_TERMS: u8 = 10;
pub const MAX_VOID_LOOKUPS: u8 = 2;
const MAX_ADDRESSES: u8 = 10;
pub const MAX_RECEIPTS: usize = 4096;
pub const REPLAY_SECONDS: i64 = 300;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// DNS actions allowed by the receiver. Each costs one term.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Action {
    A = 1,
    Mx = 2,
    Ptr = 4,
    Exists = 8,
    Include = 16,
    Redirect = 32,
}

pub const ALL_ACTIONS: u8 = Action::A as u8
    | Action::Mx as u8
    | Action::Ptr as u8
    | Action::Exists as u8
    | Action::Include as u8
    | Action::Redirect as u8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Zero prohibits DNS terms entirely.
    pub max_dns_terms: u8,
    /// Zero prohibits even the first void answer.
    pub max_void_lookups: u8,
    /// Nonempty bitwise union of Action values.
    pub allowed_actions: u8,
}

impl Policy {
    pub const MAX: Self = Self {
        max_dns_terms: MAX_DNS_TERMS,
        max_void_lookups: MAX_VOID_LOOKUPS,
        allowed_actions: ALL_ACTIONS,
    };

    fn validate(self) -> Result<Self, Denial> {
        if self.max_dns_terms > MAX_DNS_TERMS
            || self.max_void_lookups > MAX_VOID_LOOKUPS
            || self.allowed_actions == 0
            || self.allowed_actions & !ALL_ACTIONS != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_dns_terms: self.max_dns_terms.min(live.max_dns_terms),
            max_void_lookups: self.max_void_lookups.min(live.max_void_lookups),
            allowed_actions: self.allowed_actions & live.allowed_actions,
        }
        .validate()
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub policy: Policy,
    pub status: Status,
}

type Digest = [u8; 32];

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Effective ASCII dot-atom mailbox with a lowercase A-label domain.
    /// Use postmaster@HELO for a null path.
    pub sender: &'a str,
    pub peer: IpAddr,
    /// SHA-256 of the host's single-use evaluation receipt, never mail input.
    pub evaluation_sha256: Digest,
    /// Trusted receipt issuance in Unix seconds.
    pub issued_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsOutcome {
    Answer,
    NxDomain,
    /// NOERROR with zero answers.
    NoData,
    InvalidPolicy,
    TemporaryFailure,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Quarantined,
    Revoked,
    Disabled,
    Aborted,
    Forbidden,
    InvalidPolicy,
    InvalidClock,
    InvalidEvidence,
    Replay,
    Capacity,
    PermError,
    TempError,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    pub dns_terms: u8,
    pub void_lookups: u8,
}

// Security column of admin-identity's private PERM_CLASSES, including shared grants.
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

fn require_direct_user(access: &Access<'_>) -> Result<(), Denial> {
    // The session generation is independent of the SPF policy generation.
    if !access.direct || access.user.0 <= 0 || access.user.1 == 0 || access.user != access.admin {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn authorize(access: Access<'_>, tenant: i64) -> Result<(), Denial> {
    require_direct_user(&access)?;
    if access.admin_scope != Some(tenant)
        || access.roles != 1
        || !access.unconfined
        || access.global_any
        || access
            .classes
            .is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || access.permissions.len() > SECURITY_PERMISSIONS.len()
        || !access.permissions.contains("mail.security")
        || access.permissions.contains("users.impersonate")
        || access
            .permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

/// Construct in the mail-security host with sealed principals, url 2 and
/// sha2 0.10 with digest's mac feature.
#[macro_export]
macro_rules! spam_spf_void_lookup_cap_guard {
    ($binding:expr, $policy:expr $(,)?) => {
        $crate::spam_spf_void_lookup_cap_guard::SpfVoidLookupCapGuard::with_host(
            $binding,
            $policy,
            |user: &::setjoin_authz::principals::UserPrincipal,
             admin: &::setjoin_authz::principals::AdminPrincipal,
             tenant_id| {
                $crate::spam_spf_void_lookup_cap_guard::Access {
                    user: (user.user().get(), user.generation().0),
                    admin: (admin.actor().get(), admin.generation().0),
                    direct: user.domain_id() == Some(tenant_id)
                        && !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined(),
                    global_any: admin.global_any(&["mail.security"]),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
            },
            |name| matches!(::url::Host::parse(name), Ok(::url::Host::Domain(host)) if host == name),
            |left, right| {
                use ::sha2::{digest::CtOutput, Sha256};
                CtOutput::<Sha256>::new(left.into()) == CtOutput::new(right.into())
            },
        )
    };
}

type Project<U, A> = for<'a> fn(&'a U, &'a A, i64) -> Access<'a>;

struct Receipt {
    key: Digest,
    expires_at: i64,
}

pub struct SpfVoidLookupCapGuard<U, A> {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    receipts: Vec<Receipt>,
    access: Project<U, A>,
    is_domain: fn(&str) -> bool,
    same_digest: fn(Digest, Digest) -> bool,
}

impl<U, A> SpfVoidLookupCapGuard<U, A> {
    /// Trusted construction hook for the host macro. Never accept adapters
    /// from the transaction or from configurable policy.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        policy: Policy,
        access: Project<U, A>,
        is_domain: fn(&str) -> bool,
        same_digest: fn(Digest, Digest) -> bool,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: policy.validate()?,
            last_now: 0,
            receipts: Vec::new(),
            access,
            is_domain,
            same_digest,
        })
    }

    /// Record trusted terminal stops even without a usable clock or actor.
    /// Quarantine is transient and enforced after authorization in `begin`.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let s = live.status;
        self.terminal = [
            (s.legal_hold, Denial::LegalHold),
            (s.immutable, Denial::Immutable),
            (s.locked, Denial::Locked),
            (s.compromised, Denial::Compromised),
            (s.revoked, Denial::Revoked),
            (s.disabled, Denial::Disabled),
            (s.aborted, Denial::Aborted),
        ]
        .into_iter()
        .find_map(|(active, reason)| (active || self.terminal == Some(reason)).then_some(reason));
        self.terminal.map_or(Ok(()), Err)
    }

    /// Reserve the receipt before the first query. A failed or abandoned
    /// evaluation cannot restart with a fresh budget under the same key.
    pub fn begin(
        &mut self,
        user: &U,
        admin: &A,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<Evaluation<'_>, Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        let tenant = self.binding.tenant_id;
        authorize((self.access)(user, admin, tenant), tenant)?;
        if live.status.quarantined {
            return Err(Denial::Quarantined);
        }

        let floor = self.held_floor.intersect(live.policy)?;
        // Require room for a full receipt lifetime before advancing history.
        if !(0..=MAX_UNIX_SECONDS - REPLAY_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        self.held_floor = floor;
        self.last_now = now;
        self.receipts.retain(|r| r.expires_at > now);

        let key = request.evaluation_sha256;
        let expires_at = request
            .issued_at
            .checked_add(REPLAY_SECONDS)
            .filter(|&end| {
                request.issued_at >= 0
                    && request.issued_at <= now
                    && now < end
                    && end <= MAX_UNIX_SECONDS
            })
            .ok_or(Denial::InvalidEvidence)?;
        if (self.same_digest)(key, [0; 32]) {
            return Err(Denial::InvalidEvidence);
        }
        if self.receipts.iter().any(|r| (self.same_digest)(r.key, key)) {
            return Err(Denial::Replay);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(Denial::Capacity);
        }
        let peer = request.peer.to_canonical();
        if peer.is_unspecified()
            || peer.is_multicast()
            || peer.is_loopback()
            || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
            || !valid_sender(request.sender, self.is_domain)
        {
            return Err(Denial::InvalidEvidence);
        }
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push(Receipt { key, expires_at });
        Ok(Evaluation {
            policy: &self.held_floor,
            is_domain: self.is_domain,
            usage: Usage::default(),
            phase: Phase::Ready,
        })
    }

    /// Check a complete local trace in execution order. For online
    /// enforcement use begin and admit each query before dispatch.
    pub fn check(
        &mut self,
        user: &U,
        admin: &A,
        live: Live,
        request: Request<'_>,
        now: i64,
        inventory: &[Lookup<'_>],
    ) -> Result<Usage, Denial> {
        let mut evaluation = self.begin(user, admin, live, request, now)?;
        // Each step consumes a term or one of at most ten address slots.
        for &lookup in inventory {
            let outcome = match lookup {
                Lookup::Term(action, target, outcome) => {
                    evaluation.begin_lookup(action, target)?;
                    outcome
                }
                Lookup::Address(host, outcome) => {
                    evaluation.begin_address(host)?;
                    outcome
                }
            };
            evaluation.record_result(outcome)?;
        }
        evaluation.finish()
    }
}

#[derive(Clone, Copy)]
pub enum Lookup<'a> {
    Term(Action, &'a str, DnsOutcome),
    Address(&'a str, DnsOutcome),
}

#[derive(Clone, Copy)]
enum Phase {
    Ready,
    Pending(Action),
    Addresses(Action, u8),
    PendingAddress(Action, u8),
    Failed(Denial),
}

/// One budget across the entire evaluation. No query names are retained.
#[must_use]
pub struct Evaluation<'a> {
    policy: &'a Policy,
    is_domain: fn(&str) -> bool,
    usage: Usage,
    phase: Phase,
}

impl Evaluation<'_> {
    fn fail(&mut self, reason: Denial) -> Result<(), Denial> {
        if let Phase::Failed(first) = self.phase {
            return Err(first);
        }
        self.phase = Phase::Failed(reason);
        Err(reason)
    }

    /// Supply the expanded lowercase absolute name without its root dot.
    /// For PTR supply the comparison domain.
    pub fn begin_lookup(&mut self, action: Action, target: &str) -> Result<(), Denial> {
        if !matches!(self.phase, Phase::Ready | Phase::Addresses(..))
            || self.policy.allowed_actions & action as u8 == 0
        {
            return self.fail(Denial::PermError);
        }
        let Some(next) = self
            .usage
            .dns_terms
            .checked_add(1)
            .filter(|&n| n <= self.policy.max_dns_terms)
        else {
            return self.fail(Denial::PermError);
        };
        if !valid_name(target, true, self.is_domain) {
            return self.fail(Denial::PermError);
        }
        self.usage.dns_terms = next;
        self.phase = Phase::Pending(action);
        Ok(())
    }

    /// MX/PTR follow-ups cost no additional term. Every void still counts.
    pub fn begin_address(&mut self, host: &str) -> Result<(), Denial> {
        let Phase::Addresses(action, left) = self.phase else {
            return self.fail(Denial::PermError);
        };
        let Some(next) = left.checked_sub(1) else {
            return self.fail(Denial::PermError);
        };
        if !valid_name(host, false, self.is_domain) {
            return self.fail(Denial::PermError);
        }
        self.phase = Phase::PendingAddress(action, next);
        Ok(())
    }

    /// An include or redirect requires exactly one usable child policy.
    pub fn record_result(&mut self, outcome: DnsOutcome) -> Result<(), Denial> {
        let (action, next) = match (self.phase, outcome) {
            (Phase::Pending(action @ (Action::Mx | Action::Ptr)), DnsOutcome::Answer) => {
                (action, Phase::Addresses(action, MAX_ADDRESSES))
            }
            (Phase::PendingAddress(action, left), _) => (action, Phase::Addresses(action, left)),
            (Phase::Pending(action), _) => (action, Phase::Ready),
            _ => return self.fail(Denial::PermError),
        };
        match outcome {
            DnsOutcome::Answer => {}
            // RFC 7208 §5.5: a failed PTR lookup cannot match. A failed
            // forward lookup skips just that name and still uses its slot.
            DnsOutcome::TemporaryFailure if action == Action::Ptr => {}
            DnsOutcome::TemporaryFailure => return self.fail(Denial::TempError),
            DnsOutcome::InvalidPolicy => return self.fail(Denial::PermError),
            DnsOutcome::NxDomain | DnsOutcome::NoData => {
                let Some(voids) = self
                    .usage
                    .void_lookups
                    .checked_add(1)
                    .filter(|&n| n <= self.policy.max_void_lookups)
                else {
                    return self.fail(Denial::PermError);
                };
                self.usage.void_lookups = voids;
                if matches!(action, Action::Include | Action::Redirect) {
                    return self.fail(Denial::PermError);
                }
            }
        }
        self.phase = next;
        Ok(())
    }

    pub fn finish(self) -> Result<Usage, Denial> {
        match self.phase {
            Phase::Ready | Phase::Addresses(..) => Ok(self.usage),
            Phase::Failed(reason) => Err(reason),
            _ => Err(Denial::PermError),
        }
    }
}

// Whitelist bytes before URL parsing. No trimming, Unicode mapping,
// whitespace, controls, bidi overrides, fillers or variation selectors.
fn valid_name(name: &str, operand: bool, is_domain: fn(&str) -> bool) -> bool {
    name.len() <= 253
        && name
            .rsplit_once('.')
            .is_some_and(|(_, tld)| !tld.starts_with('_'))
        && name.split('.').all(|label| {
            if label.len() > 63 {
                return false;
            }
            let part = if operand {
                label.strip_prefix('_').unwrap_or(label)
            } else {
                label
            };
            !part.is_empty()
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && is_domain(name)
}

fn valid_sender(sender: &str, is_domain: fn(&str) -> bool) -> bool {
    // RFC 7208 §2.4 synthesizes this identity from HELO for a null path.
    // The domain still has to fit DNS limits even when the identity exceeds
    // the SMTP mailbox limit.
    (sender.len() <= 254 || sender.starts_with("postmaster@"))
        && sender.split_once('@').is_some_and(|(local, domain)| {
            local.len() <= 64
                && local.split('.').all(|atom| {
                    !atom.is_empty()
                        && atom.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b)
                        })
                })
                && valid_name(domain, false, is_domain)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeSet, net::Ipv4Addr};
    use Action::*;
    use Denial::*;
    use DnsOutcome::{Answer, NoData, NxDomain, TemporaryFailure};
    use Lookup::{Address, Term};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        generation: Generation(41),
    };
    const NAME: &str = "mx.example.org";
    const MAIL: Request<'static> = Request {
        binding: BINDING,
        peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        sender: "first.last+tag@example.org",
        evaluation_sha256: [1; 32],
        issued_at: 0,
    };
    const HIT: Lookup<'static> = Term(A, NAME, Answer);

    fn live() -> Live {
        Live {
            binding: BINDING,
            policy: Policy::MAX,
            status: Status::default(),
        }
    }

    struct Admin {
        permissions: BTreeSet<String>,
        classes: BTreeSet<String>,
    }

    fn admin() -> Admin {
        Admin {
            permissions: BTreeSet::from(["mail.security".into(), "users.read".into()]),
            classes: BTreeSet::from(["security".into()]),
        }
    }

    fn project<'a>(direct: &bool, admin: &'a Admin, tenant: i64) -> Access<'a> {
        Access {
            user: (1, 9),
            admin: (1, 9),
            direct: *direct,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            global_any: false,
            classes: Some(&admin.classes),
            permissions: &admin.permissions,
        }
    }

    type Guard = SpfVoidLookupCapGuard<bool, Admin>;

    fn build(binding: Binding, policy: Policy) -> Result<Guard, Denial> {
        Guard::with_host(
            binding,
            policy,
            project,
            |name| name.parse::<IpAddr>().is_err() && !name.contains("xn--bad"),
            |a, b| a == b,
        )
    }

    fn guard() -> Guard {
        build(BINDING, Policy::MAX).unwrap()
    }

    fn run(trace: &[Lookup<'_>]) -> Result<Usage, Denial> {
        guard().check(&true, &admin(), live(), MAIL, 0, trace)
    }

    #[test]
    fn exact_limits_across_includes_redirects_and_address_queries() {
        let trace = [
            Term(Include, "_spf.example.org", Answer),
            Term(Mx, NAME, Answer),
            Address(NAME, NoData),
            Address(NAME, Answer),
            Term(Ptr, NAME, Answer),
            Address(NAME, NxDomain),
            Term(Exists, NAME, Answer),
            Term(Redirect, NAME, Answer),
            HIT,
            HIT,
            HIT,
            HIT,
            HIT,
        ];
        assert_eq!(
            run(&trace),
            Ok(Usage {
                dns_terms: 10,
                void_lookups: 2
            })
        );
        assert_eq!(run(&[HIT; 11]), Err(PermError));
        assert_eq!(
            run(&[
                Term(Exists, NAME, NxDomain),
                Term(A, NAME, NoData),
                Term(Mx, NAME, Answer),
                Address(NAME, NxDomain)
            ]),
            Err(PermError)
        );
        assert_eq!(run(&[]), Ok(Usage::default()));
        for action in [Include, Redirect] {
            assert_eq!(run(&[Term(action, NAME, NoData)]), Err(PermError));
        }
    }

    #[test]
    fn exhaustion_stops_dispatch_and_cannot_be_cleared_by_another_result() {
        let mut g = guard();
        let mut e = g.begin(&true, &admin(), live(), MAIL, 0).unwrap();
        for _ in 0..MAX_DNS_TERMS {
            e.begin_lookup(A, NAME).unwrap();
            e.record_result(Answer).unwrap();
        }
        assert_eq!(e.begin_lookup(Include, NAME), Err(PermError));
        assert_eq!(e.record_result(Answer), Err(PermError));
        assert_eq!(e.finish(), Err(PermError));

        let mut g = guard();
        let mut e = g.begin(&true, &admin(), live(), MAIL, 0).unwrap();
        e.begin_lookup(Mx, NAME).unwrap();
        e.record_result(Answer).unwrap();
        for _ in 0..MAX_VOID_LOOKUPS {
            e.begin_address(NAME).unwrap();
            e.record_result(NoData).unwrap();
        }
        e.begin_address(NAME).unwrap();
        assert_eq!(e.record_result(NxDomain), Err(PermError));
        assert_eq!(e.begin_lookup(A, NAME), Err(PermError));
        assert_eq!(e.finish(), Err(PermError));
    }

    #[test]
    fn ptr_timeouts_skip_only_the_failed_lookup_and_keep_its_charge() {
        let timeout = Term(Ptr, NAME, TemporaryFailure);
        assert_eq!(
            run(&[timeout, HIT]),
            Ok(Usage {
                dns_terms: 2,
                void_lookups: 0
            })
        );
        assert_eq!(run(&[timeout, Address(NAME, Answer)]), Err(PermError));

        let failed = Address(NAME, TemporaryFailure);
        let mut trace = vec![Term(Ptr, NAME, Answer), failed];
        trace.extend([Address(NAME, Answer); 9]);
        assert_eq!(
            run(&trace),
            Ok(Usage {
                dns_terms: 1,
                void_lookups: 0
            })
        );
        trace.push(Address(NAME, Answer));
        assert_eq!(run(&trace), Err(PermError));
        assert_eq!(run(&[Term(Mx, NAME, Answer), failed]), Err(TempError));
    }

    #[test]
    fn incomplete_out_of_order_and_failed_lookups_are_terminal() {
        let mut g = guard();
        let mut e = g.begin(&true, &admin(), live(), MAIL, 0).unwrap();
        e.begin_lookup(A, NAME).unwrap();
        assert_eq!(e.finish(), Err(PermError));
        assert_eq!(run(&[Address(NAME, Answer)]), Err(PermError));
        assert_eq!(
            run(&[Term(Mx, NAME, NoData), Address(NAME, Answer)]),
            Err(PermError)
        );
        assert_eq!(run(&[Term(A, NAME, TemporaryFailure)]), Err(TempError));
        assert_eq!(
            run(&[Term(Include, NAME, DnsOutcome::InvalidPolicy)]),
            Err(PermError)
        );
        let mut trace = vec![Term(Ptr, NAME, Answer)];
        trace.extend([Address(NAME, Answer); 10]);
        assert_eq!(
            run(&trace),
            Ok(Usage {
                dns_terms: 1,
                void_lookups: 0
            })
        );
        trace.push(Address(NAME, Answer));
        assert_eq!(run(&trace), Err(PermError));
    }

    #[test]
    fn foreign_bindings_neither_set_nor_reveal_stops() {
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(42),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let other = Request { binding, ..MAIL };
            let mut stop = live();
            stop.status.legal_hold = true;
            let foreign = Live { binding, ..stop };
            assert_eq!(g.observe(foreign), Err(BindingMismatch));
            assert_eq!(
                g.check(&true, &admin(), stop, other, 0, &[]),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(live()), Ok(()));
            stop.status.legal_hold = false;
            stop.status.quarantined = true;
            assert_eq!(g.observe(stop), Ok(()));
            assert_eq!(
                g.check(&false, &admin(), stop, MAIL, -1, &[]),
                Err(Forbidden)
            );
            assert_eq!(
                g.check(&true, &admin(), stop, MAIL, -1, &[]),
                Err(Quarantined)
            );
            assert_eq!(
                g.check(&false, &admin(), live(), other, -1, &[]),
                Err(BindingMismatch)
            );
            assert_eq!(
                g.check(&true, &admin(), foreign, MAIL, 0, &[]),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(live()), Ok(()));
            stop.status.legal_hold = true;
            assert_eq!(g.observe(stop), Err(LegalHold));
            assert_eq!(
                g.check(&true, &admin(), live(), other, 0, &[]),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(foreign), Err(BindingMismatch));
        }
    }

    #[test]
    fn clockless_priority_and_authorization_precede_input_checks() {
        let mut g = guard();
        let mut bad = live();
        bad.policy.max_dns_terms = 11;
        let invalid = Request {
            sender: "",
            evaluation_sha256: [0; 32],
            ..MAIL
        };
        assert_eq!(
            g.check(&false, &admin(), bad, invalid, -1, &[HIT; 11]),
            Err(Forbidden)
        );
        bad.status.quarantined = true;
        assert_eq!(
            g.check(&false, &admin(), bad, invalid, -1, &[]),
            Err(Forbidden)
        );
        assert_eq!(
            g.check(&true, &admin(), bad, invalid, -1, &[]),
            Err(Quarantined)
        );
        assert_eq!(g.observe(live()), Ok(()));
        bad.status.disabled = true;
        assert_eq!(g.observe(bad), Err(Disabled));
        assert_eq!(
            g.check(&false, &admin(), bad, invalid, -1, &[]),
            Err(Disabled)
        );
        bad.status.revoked = true;
        assert_eq!(g.observe(bad), Err(Revoked));
        assert_eq!(
            g.check(&true, &admin(), bad, invalid, -1, &[]),
            Err(Revoked)
        );
        bad.status.compromised = true;
        assert_eq!(g.observe(bad), Err(Compromised));
        bad.status.locked = true;
        assert_eq!(g.observe(bad), Err(Locked));
        bad.status.immutable = true;
        assert_eq!(g.observe(bad), Err(Immutable));
        bad.status.legal_hold = true;
        assert_eq!(
            g.check(&false, &admin(), bad, invalid, i64::MAX, &[]),
            Err(LegalHold)
        );
        assert_eq!(g.observe(live()), Err(LegalHold));
    }

    #[test]
    fn scope_and_session_are_proven_by_one_direct_security_role() {
        let a = admin();
        let tenant = BINDING.tenant_id;
        let valid = || project(&true, &a, tenant);
        assert_ne!(valid().user.1, BINDING.generation.0);
        assert_eq!(authorize(valid(), tenant), Ok(()));
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let wrong = BTreeSet::from(["system".into()]);
        for access in [
            Access {
                direct: false,
                ..valid()
            },
            Access {
                user: (0, 9),
                admin: (0, 9),
                ..valid()
            },
            Access {
                user: (1, 0),
                admin: (1, 0),
                ..valid()
            },
            Access {
                admin: (2, 9),
                ..valid()
            },
            Access {
                admin: (1, 41),
                ..valid()
            },
            Access {
                admin_scope: None,
                ..valid()
            },
            Access {
                admin_scope: Some(8),
                ..valid()
            },
            Access {
                roles: 0,
                ..valid()
            },
            Access {
                roles: 2,
                ..valid()
            },
            Access {
                unconfined: false,
                ..valid()
            },
            Access {
                global_any: true,
                ..valid()
            },
            Access {
                classes: None,
                ..valid()
            },
            Access {
                classes: Some(&mixed),
                ..valid()
            },
            Access {
                classes: Some(&wrong),
                ..valid()
            },
        ] {
            assert_eq!(authorize(access, tenant), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "mail.security.extra",
            "system.config",
            "audit.read",
        ] {
            let mut grants = a.permissions.clone();
            grants.insert(extra.into());
            assert_eq!(
                authorize(
                    Access {
                        permissions: &grants,
                        ..valid()
                    },
                    tenant
                ),
                Err(Forbidden)
            );
        }
        let grants = BTreeSet::from(["security.write".into()]);
        assert_eq!(
            authorize(
                Access {
                    permissions: &grants,
                    ..valid()
                },
                tenant
            ),
            Err(Forbidden)
        );
    }

    #[test]
    fn full_security_column_including_shared_permissions_is_accepted() {
        let (_, source) = include_str!("../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
        let mut a = admin();
        a.permissions = security.into_iter().map(String::from).collect();
        assert!(guard().check(&true, &a, live(), MAIL, 0, &[]).is_ok());
    }

    #[test]
    fn stale_policy_cannot_restore_either_limit_or_a_removed_action() {
        let mut g = guard();
        let mut tight = live();
        tight.policy = Policy {
            max_dns_terms: 1,
            max_void_lookups: 0,
            allowed_actions: A as u8,
        };
        assert_eq!(
            g.check(&true, &admin(), tight, MAIL, 0, &[HIT; 2]),
            Err(PermError)
        );
        for (key, trace) in [
            (2, &[HIT; 2][..]),
            (3, &[Term(A, NAME, NoData)][..]),
            (4, &[Term(Mx, NAME, Answer)][..]),
        ] {
            let request = Request {
                evaluation_sha256: [key; 32],
                ..MAIL
            };
            assert_eq!(
                g.check(&true, &admin(), live(), request, 1, trace),
                Err(PermError)
            );
        }
        assert_eq!(g.held_floor, tight.policy);
        let next = Request {
            evaluation_sha256: [5; 32],
            ..MAIL
        };
        assert!(g.check(&true, &admin(), live(), next, 1, &[HIT]).is_ok());
        tight.policy.max_dns_terms = 0;
        let last = Request {
            evaluation_sha256: [6; 32],
            ..MAIL
        };
        assert_eq!(
            g.check(&true, &admin(), tight, last, 1, &[HIT]),
            Err(PermError)
        );
    }

    #[test]
    fn disjoint_invalid_or_unauthorized_updates_cannot_poison_history() {
        let mut g = guard();
        let initial = Policy {
            allowed_actions: A as u8,
            ..Policy::MAX
        };
        let snapshot = Live {
            policy: initial,
            ..live()
        };
        assert!(g.check(&true, &admin(), snapshot, MAIL, 1, &[]).is_ok());
        let tight = Policy {
            max_dns_terms: 0,
            max_void_lookups: 0,
            ..initial
        };
        for policy in [
            Policy {
                allowed_actions: Mx as u8,
                ..tight
            },
            Policy {
                allowed_actions: 0,
                ..tight
            },
            Policy {
                allowed_actions: u8::MAX,
                ..tight
            },
            Policy {
                max_void_lookups: 3,
                ..tight
            },
            Policy {
                max_dns_terms: 11,
                ..tight
            },
        ] {
            let bad = Live { policy, ..live() };
            assert_eq!(
                g.check(&true, &admin(), bad, MAIL, REPLAY_SECONDS, &[]),
                Err(InvalidPolicy)
            );
        }
        let update = Live {
            policy: tight,
            ..live()
        };
        assert_eq!(
            g.check(&false, &admin(), update, MAIL, REPLAY_SECONDS, &[]),
            Err(Forbidden)
        );
        for now in [-1, 0, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(
                g.check(&true, &admin(), update, MAIL, now, &[]),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.held_floor, initial);
        assert_eq!(g.last_now, 1);
        assert_eq!(g.check(&true, &admin(), live(), MAIL, 2, &[]), Err(Replay));
    }

    #[test]
    fn invalid_bindings_policy_receipts_and_canonical_peers() {
        for binding in [
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                tenant_id: 0,
                ..BINDING
            },
        ] {
            assert!(matches!(build(binding, Policy::MAX), Err(InvalidBinding)));
        }
        assert!(matches!(
            build(
                BINDING,
                Policy {
                    max_void_lookups: 3,
                    ..Policy::MAX
                }
            ),
            Err(InvalidPolicy)
        ));
        let mut g = guard();
        for bad in [
            Request {
                issued_at: -1,
                ..MAIL
            },
            Request {
                issued_at: 1,
                ..MAIL
            },
            Request {
                issued_at: i64::MAX,
                ..MAIL
            },
            Request {
                evaluation_sha256: [0; 32],
                ..MAIL
            },
            Request {
                peer: IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
                ..MAIL
            },
            Request {
                peer: IpAddr::V4(Ipv4Addr::BROADCAST),
                ..MAIL
            },
            Request {
                peer: IpAddr::V6(Ipv4Addr::BROADCAST.to_ipv6_mapped()),
                ..MAIL
            },
        ] {
            assert_eq!(
                g.check(&true, &admin(), live(), bad, 0, &[]),
                Err(InvalidEvidence)
            );
        }
        assert!(g.receipts.is_empty());
    }

    #[test]
    fn exhausted_keys_are_isolated_and_expired_entries_reclaimed_at_capacity() {
        let mut g = guard();
        assert_eq!(
            g.check(&true, &admin(), live(), MAIL, 0, &[HIT; 11]),
            Err(PermError)
        );
        assert_eq!(g.check(&true, &admin(), live(), MAIL, 1, &[]), Err(Replay));
        let other = Request {
            evaluation_sha256: [2; 32],
            issued_at: 1,
            ..MAIL
        };
        assert!(g.check(&true, &admin(), live(), other, 1, &[]).is_ok());
        for id in 2..MAX_RECEIPTS {
            let mut key = [0; 32];
            for (byte, value) in key.iter_mut().zip(id.to_be_bytes()) {
                *byte = value;
            }
            let request = Request {
                evaluation_sha256: key,
                ..MAIL
            };
            assert!(g.check(&true, &admin(), live(), request, 1, &[]).is_ok());
        }
        let third = Request {
            evaluation_sha256: [4; 32],
            ..other
        };
        assert_eq!(
            g.check(&true, &admin(), live(), third, 2, &[]),
            Err(Capacity)
        );
        assert_eq!(
            g.check(&true, &admin(), live(), MAIL, REPLAY_SECONDS, &[]),
            Err(InvalidEvidence)
        );
        assert_eq!(
            g.check(&true, &admin(), live(), other, REPLAY_SECONDS, &[]),
            Err(Replay)
        );
        assert!(g
            .check(&true, &admin(), live(), third, REPLAY_SECONDS, &[])
            .is_ok());
        assert_eq!(g.receipts.len(), 2);
    }

    #[test]
    fn null_path_identity_accepts_the_full_helo_domain_only() {
        let label = "a".repeat(63);
        let helo = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(helo.len(), 253);
        let check = |sender: &str| {
            let request = Request { sender, ..MAIL };
            guard().check(&true, &admin(), live(), request, 0, &[])
        };
        assert_eq!(check(&format!("postmaster@{helo}")), Ok(Usage::default()));
        for sender in [
            format!("postmaster@{helo}b"),
            format!("postmasterx@{helo}"),
            format!("a@{helo}"),
        ] {
            assert_eq!(check(&sender), Err(InvalidEvidence));
        }
    }

    #[test]
    fn names_and_senders_reject_invisibles_before_parsing() {
        for c in (0..=0x1f)
            .chain(0x7f..=0x9f)
            .chain(0xfe00..=0xfe0f)
            .chain(0xe0100..=0xe01ef)
            .filter_map(char::from_u32)
            .chain([
                ' ', '\u{a0}', '\u{34f}', '\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}',
                '\u{200b}', '\u{202e}', '\u{2066}', '\u{3000}', '\u{feff}',
            ])
        {
            let name = format!("mx{c}.example.org");
            assert_eq!(run(&[Term(A, &name, Answer)]), Err(PermError));
            for sender in [format!("x{c}@example.org"), format!("x@{name}")] {
                let bad = Request {
                    sender: &sender,
                    ..MAIL
                };
                assert_eq!(
                    guard().check(&true, &admin(), live(), bad, 0, &[]),
                    Err(InvalidEvidence)
                );
            }
        }
        for name in [
            "",
            "localhost",
            "xn--bad.org",
            "a..org",
            "-a.org",
            "a-.org",
            "192.0.2.1",
            "example.org.",
            "a._org",
            &"a".repeat(254),
            &format!("{}.org", "a".repeat(64)),
        ] {
            assert_eq!(run(&[Term(A, name, Answer)]), Err(PermError));
        }
        assert_eq!(
            format!("{:?}", run(&[HIT])),
            "Ok(Usage { dns_terms: 1, void_lookups: 0 })"
        );
        assert_eq!(format!("{:?}", run(&[HIT; 11])), "Err(PermError)");
    }
}
