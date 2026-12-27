//! Admission of a complete CRL or a cumulative delta paired with its complete
//! base. This profile requires exact equality with the deltaCRLIndicator, a
//! stricter rule than the lower bound in RFC 5280 section 5.2.4.
//!
//! Authenticate both signatures, issuer, cRLSign authority, critical extensions
//! and identical distribution scope before projecting the signed fields. Reject
//! duplicate or missing mandatory fields and never supply a delta as a base.
//! Provision one guard per tenant, issuer generation and direct CRL scope.
//! Serialize updates and replay durable observations, policy and accepted history
//! before serving after restart. Enforce both deadlines at use time. Admission
//! alone establishes neither trust nor the status of an individual certificate.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub use crate::crl_delta_freshness_guard::MAX_AGE_SECS as MAX_WINDOW_SECS;
pub use crate::crl_issuer_pin_guard::Generation;

const MAX_UNIX_SECS: i64 = 253_402_300_799;
const WRITE: &str = "security.write";

// Security column of admin-identity's private PERM_CLASSES, including shared
// permissions. The catalog parity test checks this projection.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    WRITE,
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

/// Only fixed diagnostic codes are printable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    Unknown,
    Forbidden,
    InvalidPolicy,
    InvalidClock,
    InvalidWindow,
    Future,
    Expired,
    InvalidNumber,
    MissingBase,
    WrongBase,
    DeltaForbidden,
    NumberRollback,
    UpdateRollback,
}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    issuer_spki_pin: CtOutput<Sha256>,
    generation: Generation,
}

impl Binding {
    /// Pin SHA-256 of the complete DER SubjectPublicKeyInfo independently.
    pub fn new(
        tenant_id: i64,
        issuer_spki_pin: [u8; 32],
        generation: Generation,
    ) -> Result<Self, Denial> {
        let pin = CtOutput::<Sha256>::new(issuer_spki_pin.into());
        if tenant_id <= 0 || generation == Generation(0) || pin == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            issuer_spki_pin: pin,
            generation,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.generation == other.generation)
            & (self.issuer_spki_pin == other.issuer_spki_pin)
    }
}

/// Increasing priority. Disabled and stronger observations are permanent.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Status {
    Good,
    Unknown,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive per-list window limit in seconds.
    pub max_window_secs: i64,
    /// Require a delta and its base. Otherwise a complete CRL alone is eligible.
    pub require_delta_base: bool,
    /// False permits only complete CRLs. A delta always needs its exact base.
    pub allow_delta: bool,
}

impl Policy {
    pub const MAX: Self = Self {
        max_window_secs: MAX_WINDOW_SECS,
        require_delta_base: false,
        allow_delta: true,
    };

    fn validate(self) -> Result<Self, Denial> {
        if !(1..=MAX_WINDOW_SECS).contains(&self.max_window_secs)
            || (self.require_delta_base && !self.allow_delta)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_window_secs: self.max_window_secs.min(live.max_window_secs),
            require_delta_base: self.require_delta_base || live.require_delta_base,
            allow_delta: self.allow_delta && live.allow_delta,
        }
        .validate()
    }
}

/// Current authenticated issuer state, independent of either signed list.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy,
}

/// Independently verified complete CRL used to apply a cumulative delta.
#[derive(Clone, Copy)]
pub struct Base<'a> {
    pub binding: &'a Binding,
    pub base_crl_number: &'a [u8],
    pub this_update: i64,
    pub next_update: i64,
}

/// Use Unix seconds and canonical DER INTEGER contents (including sign padding)
/// for every number. Only a standalone complete list omits both optional fields.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: &'a Binding,
    pub crl_number: &'a [u8],
    pub delta_crl_indicator: Option<&'a [u8]>,
    pub base: Option<Base<'a>>,
    pub this_update: i64,
    pub next_update: i64,
}

// RFC 5280 section 5.2.3 permits zero and up to 20 octets. Zero extension
// keeps numeric order across different encoded lengths without truncation.
type Number = [u8; 20];

fn number(bytes: &[u8]) -> Result<Number, Denial> {
    if bytes.len() > 20 || matches!(bytes, [] | [0x80..=0xff, ..] | [0, 0..=0x7f, ..]) {
        return Err(Denial::InvalidNumber);
    }
    let mut result = [0; 20];
    for (out, byte) in result.iter_mut().rev().zip(bytes.iter().rev()) {
        *out = *byte;
    }
    Ok(result)
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Update {
    number: Number,
    this_update: i64,
    next_update: i64,
}

impl Update {
    fn fresh(self, now: i64, policy: Policy) -> Result<(), Denial> {
        let window = self
            .next_update
            .checked_sub(self.this_update)
            .ok_or(Denial::InvalidWindow)?;
        if self.this_update < 0
            || self.next_update > MAX_UNIX_SECS
            || !(1..=policy.max_window_secs).contains(&window)
        {
            return Err(Denial::InvalidWindow);
        }
        if self.this_update > now {
            return Err(Denial::Future);
        }
        if now >= self.next_update {
            return Err(Denial::Expired);
        }
        Ok(())
    }

    fn follows(self, earlier: Self) -> Result<(), Denial> {
        if self.number <= earlier.number {
            return Err(Denial::NumberRollback);
        }
        if self.this_update < earlier.this_update {
            return Err(Denial::UpdateRollback);
        }
        Ok(())
    }
}

struct Installed {
    base: Update,
    latest: Update,
}

struct Access<'a> {
    user: (i64, u64),
    admin: (i64, u64),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant)
            || !self.direct
            || self.user.0 <= 0
            || self.user.1 == 0
            || self.user != self.admin
            // The unconfined assignment must itself grant security.write.
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self.classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Constant space per binding. Expiration never clears the number history.
pub struct X509CrlDeltaFreshGuard {
    expected: Binding,
    terminal: Status,
    held_floor: Policy,
    last_now: i64,
    installed: Option<Installed>,
}

impl X509CrlDeltaFreshGuard {
    pub fn new(expected: Binding, policy: Policy) -> Result<Self, Denial> {
        Ok(Self {
            expected,
            terminal: Status::Good,
            held_floor: policy.validate()?,
            last_now: 0,
            installed: None,
        })
    }

    /// Latch trusted terminal events without a clock or principal. Success
    /// means only that there is no terminal latch. Transient status requires
    /// authorization and is evaluated on each admission.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if !self.expected.matches(binding) {
            return Err(Denial::BindingMismatch);
        }
        let effective = self.terminal.max(status);
        let reason = match effective {
            Status::Good | Status::Unknown | Status::Quarantined => return Ok(()),
            Status::Disabled => Denial::Disabled,
            Status::Revoked => Denial::Revoked,
            Status::Compromised => Denial::Compromised,
            Status::Locked => Denial::Locked,
            Status::Immutable => Denial::Immutable,
            Status::LegalHold => Denial::LegalHold,
        };
        self.terminal = effective;
        Err(reason)
    }

    /// Admit a new signed update under a single direct tenant security grant.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, request, now, |tenant| {
            Access {
                user: (user.user().get(), user.generation().0),
                admin: (admin.actor().get(), admin.generation().0),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: admin.global_any(SECURITY_PERMISSIONS),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant)
        })
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if !self.expected.matches(request.binding)
            || request
                .base
                .is_some_and(|base| !self.expected.matches(base.binding))
        {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.binding, live.status)?;
        authorize(self.expected.tenant_id)?;
        let policy = self.held_floor.intersect(live.policy)?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        // A trusted tightening or observation of expiry survives a rejected list.
        self.held_floor = policy;
        self.last_now = now;
        match live.status {
            Status::Quarantined => return Err(Denial::Quarantined),
            Status::Unknown => return Err(Denial::Unknown),
            _ => {}
        }

        let latest = Update {
            number: number(request.crl_number)?,
            this_update: request.this_update,
            next_update: request.next_update,
        };
        latest.fresh(now, policy)?;
        if let Some(previous) = &self.installed {
            latest.follows(previous.latest)?;
        }
        let base = match (request.delta_crl_indicator, request.base) {
            (None, None) if !policy.require_delta_base => latest,
            (None, Some(_)) => return Err(Denial::WrongBase),
            (_, None) => return Err(Denial::MissingBase),
            (Some(_), Some(_)) if !policy.allow_delta => return Err(Denial::DeltaForbidden),
            (Some(indicator), Some(full)) => {
                let base = Update {
                    number: number(full.base_crl_number)?,
                    this_update: full.this_update,
                    next_update: full.next_update,
                };
                if number(indicator)? != base.number {
                    return Err(Denial::WrongBase);
                }
                base.fresh(now, policy)?;
                latest.follows(base)?;
                if let Some(previous) = &self.installed {
                    // Reuse the exact complete list or advance the entire chain.
                    if base != previous.base {
                        base.follows(previous.latest)?;
                    }
                }
                base
            }
        };
        self.installed = Some(Installed { base, latest });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, *};

    const POLICY: Policy = Policy {
        max_window_secs: 60,
        ..Policy::MAX
    };
    const PAIRED: Policy = Policy {
        require_delta_base: true,
        ..POLICY
    };
    const COMPLETE: Policy = Policy {
        allow_delta: false,
        ..POLICY
    };

    fn binding() -> Binding {
        Binding::new(7, [42; 32], Generation(1)).unwrap()
    }

    fn guard() -> X509CrlDeltaFreshGuard {
        X509CrlDeltaFreshGuard::new(binding(), POLICY).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Good,
            policy: POLICY,
        }
    }

    fn full<'a>(binding: &'a Binding, crl_number: &'a [u8]) -> Request<'a> {
        Request {
            binding,
            crl_number,
            this_update: 100,
            next_update: 160,
            delta_crl_indicator: None,
            base: None,
        }
    }

    fn delta<'a>(binding: &'a Binding, n: &'a [u8], base: &'a [u8]) -> Request<'a> {
        Request {
            delta_crl_indicator: Some(base),
            base: Some(Base {
                binding,
                base_crl_number: base,
                this_update: 100,
                next_update: 160,
            }),
            ..full(binding, n)
        }
    }

    fn authorized(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 7);
        Ok(())
    }

    fn unexpected(_: i64) -> Result<(), Denial> {
        unreachable!("authorization must follow binding and terminal checks")
    }

    #[test]
    fn every_binding_precedes_terminal_reads_and_writes() {
        for (tenant, pin, generation) in [(0, 1, 1), (-1, 1, 1), (7, 0, 1), (7, 1, 0)] {
            assert!(matches!(
                Binding::new(tenant, [pin; 32], Generation(generation)),
                Err(InvalidBinding)
            ));
        }
        let b = binding();
        let request = delta(&b, &[11], &[10]);
        let event = Live {
            status: Status::Compromised,
            ..live(&b)
        };
        for other in [
            Binding::new(8, [42; 32], Generation(1)).unwrap(),
            Binding::new(7, [43; 32], Generation(1)).unwrap(),
            Binding::new(7, [42; 32], Generation(2)).unwrap(),
        ] {
            let mut g = guard();
            let foreign_base = Base {
                binding: &other,
                ..request.base.unwrap()
            };
            for expected in [Ok(()), Err(Revoked)] {
                if expected.is_err() {
                    assert_eq!(g.observe(&b, Status::Revoked), expected);
                }
                for (state, candidate) in [
                    (
                        Live {
                            binding: &other,
                            ..event
                        },
                        request,
                    ),
                    (
                        event,
                        Request {
                            binding: &other,
                            ..request
                        },
                    ),
                    (
                        event,
                        Request {
                            base: Some(foreign_base),
                            ..request
                        },
                    ),
                ] {
                    assert_eq!(
                        g.evaluate(state, candidate, -1, unexpected),
                        Err(BindingMismatch)
                    );
                }
                assert_eq!(g.observe(&other, Status::Compromised), Err(BindingMismatch));
                assert_eq!(g.observe(&b, Status::Good), expected);
            }
        }
    }

    #[test]
    fn clockless_observations_upgrade_but_never_clear_terminal_evidence() {
        let b = binding();
        let mut g = guard();
        let mut state = live(&b);
        state.policy.max_window_secs = 0;
        for (status, reason) in [
            (Status::Disabled, Disabled),
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
            (Status::Locked, Locked),
            (Status::Immutable, Immutable),
            (Status::LegalHold, LegalHold),
        ] {
            state.status = status;
            assert_eq!(
                g.evaluate(state, full(&b, &[]), i64::MAX, unexpected),
                Err(reason)
            );
            for lower in [
                Status::Good,
                Status::Unknown,
                Status::Quarantined,
                Status::Revoked,
            ] {
                if lower < status {
                    assert_eq!(g.observe(&b, lower), Err(reason));
                }
            }
        }
        assert_eq!(g.last_now, 0);
        assert!(g.installed.is_none());
    }

    #[test]
    fn authorization_precedes_transient_status_policy_clock_and_list_checks() {
        let b = binding();
        let mut g = guard();
        for status in [Status::Good, Status::Quarantined, Status::Unknown] {
            let state = Live { status, ..live(&b) };
            for (cap, now) in [(0, 100), (1, -1), (1, 100)] {
                let policy = Policy {
                    max_window_secs: cap,
                    ..PAIRED
                };
                let bad = Live { policy, ..state };
                assert_eq!(
                    g.evaluate(bad, full(&b, &[]), now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(g.last_now, 0);
        for (status, reason) in [
            (Status::Quarantined, Quarantined),
            (Status::Unknown, Unknown),
        ] {
            let state = Live { status, ..live(&b) };
            assert_eq!(
                g.evaluate(state, full(&b, &[10]), 100, authorized),
                Err(reason)
            );
        }
        assert_eq!(
            g.evaluate(live(&b), full(&b, &[10]), 100, authorized),
            Ok(())
        );
    }

    #[test]
    fn exact_base_is_mandatory_even_when_complete_lists_are_allowed() {
        let b = binding();
        let mut g = guard();
        let request = delta(&b, &[11], &[10]);
        assert_eq!(
            g.evaluate(
                live(&b),
                Request {
                    base: None,
                    ..request
                },
                100,
                authorized
            ),
            Err(MissingBase)
        );
        assert_eq!(
            g.evaluate(
                live(&b),
                Request {
                    delta_crl_indicator: None,
                    ..request
                },
                100,
                authorized
            ),
            Err(WrongBase)
        );
        for indicator in [9, 11] {
            let wrong = Request {
                delta_crl_indicator: Some(&[indicator]),
                ..request
            };
            assert_eq!(g.evaluate(live(&b), wrong, 100, authorized), Err(WrongBase));
        }
        for base in [11, 12] {
            assert_eq!(
                g.evaluate(live(&b), delta(&b, &[11], &[base]), 100, authorized),
                Err(NumberRollback)
            );
        }
        assert_eq!(g.evaluate(live(&b), request, 100, authorized), Ok(()));
    }

    #[test]
    fn complete_and_delta_updates_share_history_across_base_replacements() {
        let b = binding();
        let mut g = guard();
        let mut apply = |request| g.evaluate(live(&b), request, 110, authorized);
        assert_eq!(apply(full(&b, &[10])), Ok(()));
        let first = Request {
            this_update: 105,
            ..delta(&b, &[11], &[10])
        };
        assert_eq!(apply(first), Ok(()));
        for n in [&[10], &[11]] {
            assert_eq!(apply(full(&b, n)), Err(NumberRollback));
            assert_eq!(apply(delta(&b, n, &[10])), Err(NumberRollback));
        }
        assert_eq!(apply(delta(&b, &[12], &[10])), Err(UpdateRollback));
        let second = Request {
            crl_number: &[12],
            ..first
        };
        let changed = Base {
            next_update: 159,
            ..second.base.unwrap()
        };
        assert_eq!(
            apply(Request {
                base: Some(changed),
                ..second
            }),
            Err(NumberRollback)
        );
        assert_eq!(apply(second), Ok(()));
        assert_eq!(
            apply(Request {
                this_update: 106,
                ..full(&b, &[13])
            }),
            Ok(())
        );
        assert_eq!(
            apply(Request {
                this_update: 107,
                ..delta(&b, &[14], &[10])
            }),
            Err(NumberRollback)
        );
        let paired = Request {
            base: Some(Base {
                binding: &b,
                base_crl_number: &[13],
                this_update: 106,
                next_update: 160,
            }),
            this_update: 107,
            ..delta(&b, &[14], &[13])
        };
        assert_eq!(apply(paired), Ok(()));
    }

    #[test]
    fn a_new_generation_has_independent_time_policy_number_and_terminal_state() {
        let b = binding();
        let mut old = guard();
        let next = Binding::new(7, [42; 32], Generation(2)).unwrap();
        let mut current = X509CrlDeltaFreshGuard::new(next.clone(), POLICY).unwrap();
        let strict = Live {
            policy: PAIRED,
            ..live(&b)
        };
        assert_eq!(
            old.evaluate(strict, delta(&b, &[99], &[98]), 150, authorized),
            Ok(())
        );
        assert_eq!(old.observe(&b, Status::Compromised), Err(Compromised));
        let request = full(&next, &[1]);
        let quarantined = Live {
            status: Status::Quarantined,
            ..live(&b)
        };
        assert_eq!(
            old.evaluate(quarantined, request, 100, unexpected),
            Err(BindingMismatch)
        );
        assert_eq!(
            current.evaluate(live(&next), request, 100, authorized),
            Ok(())
        );
        assert_eq!(
            current.evaluate(live(&next), delta(&next, &[3], &[2]), 100, authorized),
            Ok(())
        );
    }

    #[test]
    fn full_width_canonical_der_numbers_only() {
        let b = binding();
        let mut g = guard();
        let request = delta(&b, &[1], &[0]);
        for invalid in [&[][..], &[0, 1], &[0x80], &[1; 21]] {
            for bad in [
                full(&b, invalid),
                Request {
                    delta_crl_indicator: Some(invalid),
                    ..request
                },
                delta(&b, &[1], invalid),
            ] {
                assert_eq!(
                    g.evaluate(live(&b), bad, 100, authorized),
                    Err(InvalidNumber)
                );
            }
        }
        assert_eq!(g.evaluate(live(&b), request, 100, authorized), Ok(()));
        for n in [&[0x7f][..], &[0, 0x80], &[1; 20]] {
            assert_eq!(g.evaluate(live(&b), full(&b, n), 100, authorized), Ok(()));
        }
        assert_eq!(
            g.evaluate(live(&b), delta(&b, &[2; 20], &[1; 20]), 100, authorized),
            Ok(())
        );
        assert_eq!(
            g.evaluate(live(&b), full(&b, &[1; 20]), 100, authorized),
            Err(NumberRollback)
        );
    }

    #[test]
    fn both_signed_windows_are_bounded_and_expire_exclusively() {
        let b = binding();
        let request = delta(&b, &[2], &[1]);
        for (this_update, next_update, reason) in [
            (i64::MIN, i64::MAX, InvalidWindow),
            (-1, 1, InvalidWindow),
            (100, 100, InvalidWindow),
            (101, 100, InvalidWindow),
            (100, 161, InvalidWindow),
            (MAX_UNIX_SECS, MAX_UNIX_SECS + 1, InvalidWindow),
            (101, 160, Future),
            (40, 100, Expired),
        ] {
            let base = Base {
                this_update,
                next_update,
                ..request.base.unwrap()
            };
            for bad in [
                Request {
                    this_update,
                    next_update,
                    ..request
                },
                Request {
                    base: Some(base),
                    ..request
                },
            ] {
                assert_eq!(
                    guard().evaluate(live(&b), bad, 100, authorized),
                    Err(reason)
                );
            }
        }
        let mut g = guard();
        assert_eq!(g.evaluate(live(&b), request, 100, authorized), Ok(()));
        let newer = delta(&b, &[3], &[1]);
        assert_eq!(g.evaluate(live(&b), newer, 160, authorized), Err(Expired));
        assert_eq!(
            g.evaluate(live(&b), newer, 159, authorized),
            Err(InvalidClock)
        );
        let replay = Request {
            this_update: 160,
            next_update: 161,
            ..full(&b, &[2])
        };
        assert_eq!(
            g.evaluate(live(&b), replay, 160, authorized),
            Err(NumberRollback)
        );
        assert_eq!(guard().evaluate(live(&b), newer, 159, authorized), Ok(()));
        let epoch = Request {
            this_update: 0,
            next_update: 1,
            ..full(&b, &[0])
        };
        assert_eq!(guard().evaluate(live(&b), epoch, 0, authorized), Ok(()));
    }

    #[test]
    fn stale_policy_cannot_undo_even_a_tightening_that_rejected_a_list() {
        let b = binding();
        let mut g = guard();
        let strict = Live {
            policy: Policy {
                max_window_secs: 50,
                ..PAIRED
            },
            ..live(&b)
        };
        let pair = delta(&b, &[2], &[1]);
        assert_eq!(
            g.evaluate(strict, pair, 100, authorized),
            Err(InvalidWindow)
        );
        let short = Request {
            next_update: 150,
            ..full(&b, &[1])
        };
        assert_eq!(
            g.evaluate(live(&b), short, 100, authorized),
            Err(MissingBase)
        );
        let shorter = Request {
            next_update: 150,
            ..pair
        };
        assert_eq!(
            g.evaluate(live(&b), shorter, 100, authorized),
            Err(InvalidWindow)
        );
        let base = Base {
            next_update: 150,
            ..pair.base.unwrap()
        };
        let bounded = Request {
            base: Some(base),
            ..shorter
        };
        assert_eq!(g.evaluate(live(&b), bounded, 100, authorized), Ok(()));
    }

    #[test]
    fn disjoint_valid_policies_cannot_mutate_any_history_in_either_order() {
        let b = binding();
        for (initial, conflicting, first) in [
            (COMPLETE, PAIRED, full(&b, &[2])),
            (PAIRED, COMPLETE, delta(&b, &[2], &[1])),
        ] {
            let mut g = guard();
            let state = Live {
                policy: initial,
                ..live(&b)
            };
            assert_eq!(g.evaluate(state, first, 100, authorized), Ok(()));
            let policy = Policy {
                max_window_secs: 1,
                ..conflicting
            };
            assert!(policy.validate().is_ok());
            let disjoint = Live { policy, ..live(&b) };
            assert_eq!(
                g.evaluate(disjoint, full(&b, &[99]), 150, authorized),
                Err(InvalidPolicy)
            );
            assert_eq!(g.last_now, 100);
            assert_eq!(g.held_floor.max_window_secs, 60);
            assert_eq!(
                g.evaluate(live(&b), first, 100, authorized),
                Err(NumberRollback)
            );
            let next = Request {
                crl_number: &[3],
                ..first
            };
            assert_eq!(g.evaluate(live(&b), next, 100, authorized), Ok(()));
            if !initial.allow_delta {
                assert_eq!(
                    g.evaluate(live(&b), delta(&b, &[4], &[3]), 100, authorized),
                    Err(DeltaForbidden)
                );
            }
        }
    }

    #[test]
    fn bad_clock_or_policy_never_poisons_the_floor_or_history() {
        let b = binding();
        let mut g = guard();
        let first = full(&b, &[1]);
        assert_eq!(g.evaluate(live(&b), first, 100, authorized), Ok(()));
        for policy in [
            Policy {
                max_window_secs: 0,
                ..PAIRED
            },
            Policy {
                max_window_secs: -1,
                ..PAIRED
            },
            Policy {
                max_window_secs: MAX_WINDOW_SECS + 1,
                ..PAIRED
            },
            Policy {
                max_window_secs: i64::MAX,
                ..PAIRED
            },
            Policy {
                allow_delta: false,
                ..PAIRED
            },
        ] {
            assert!(matches!(
                X509CrlDeltaFreshGuard::new(binding(), policy),
                Err(InvalidPolicy)
            ));
            let state = Live { policy, ..live(&b) };
            assert_eq!(
                g.evaluate(state, full(&b, &[99]), 150, authorized),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 99, MAX_UNIX_SECS + 1, i64::MAX] {
            let state = Live {
                policy: PAIRED,
                ..live(&b)
            };
            assert_eq!(
                g.evaluate(state, delta(&b, &[99], &[1]), now, authorized),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.last_now, 100);
        assert_eq!(
            g.evaluate(live(&b), first, 100, authorized),
            Err(NumberRollback)
        );
        assert_eq!(
            g.evaluate(live(&b), full(&b, &[2]), 100, authorized),
            Ok(())
        );
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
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
    }

    #[test]
    fn direct_security_grant_must_come_from_one_unconfined_tenant_role() {
        let classes = BTreeSet::from(["security".into()]);
        let wrong = BTreeSet::from(["audit".into()]);
        let mixed = BTreeSet::from(["audit".into(), "security".into()]);
        let permissions = BTreeSet::from([WRITE.into(), "users.read".into()]);
        let valid = || Access {
            user: (5, 2),
            admin: (5, 2),
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(valid().require_direct_user(7), Ok(()));
        for invalid in [
            Access {
                domain: None,
                ..valid()
            },
            Access {
                domain: Some(8),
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
                global: true,
                ..valid()
            },
            Access {
                unconfined: false,
                ..valid()
            },
            Access {
                direct: false,
                ..valid()
            },
            Access {
                user: (0, 2),
                admin: (0, 2),
                ..valid()
            },
            Access {
                user: (5, 0),
                admin: (5, 0),
                ..valid()
            },
            Access {
                admin: (6, 2),
                ..valid()
            },
            Access {
                admin: (5, 3),
                ..valid()
            },
            Access {
                classes: None,
                ..valid()
            },
            Access {
                classes: Some(&wrong),
                ..valid()
            },
            Access {
                classes: Some(&mixed),
                ..valid()
            },
        ] {
            assert_eq!(invalid.require_direct_user(7), Err(Forbidden));
        }
        for grants in [
            BTreeSet::from(["users.read".into()]),
            BTreeSet::from([WRITE.into(), "users.impersonate".into()]),
            BTreeSet::from([WRITE.into(), "audit.read".into()]),
            BTreeSet::from([WRITE.into(), "users.read.extra".into()]),
        ] {
            let access = Access {
                permissions: &grants,
                ..valid()
            };
            assert_eq!(access.require_direct_user(7), Err(Forbidden));
        }
    }
}
