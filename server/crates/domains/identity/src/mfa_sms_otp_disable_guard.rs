//! Serialize one guard per account generation under the identity fence. Supply
//! fresh policy, inventory and a verified ceremony from server authority. The
//! caller owns factor verification, durable one-time claims and enrollment.
//! Preserve restrictions, clock, burns and terminal evidence even on denial.
//! On state loss invalidate outstanding ceremonies and reconcile before reuse.
#![forbid(unsafe_code)]

use crate::passkey_challenge_ttl_guard::MAX_TTL_SECS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;
use subtle::{Choice, ConstantTimeEq};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_SPENT: usize = 64;
type Pin = CtOutput<Sha256>;

/// Internal only. Return a uniform refusal outside the identity service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Compromised,
    Locked,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    MethodDenied,
    InvalidEnrollment,
    InvalidCeremony,
    Replay,
    AtCapacity,
    Unavailable,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
}

impl Binding {
    pub fn new(tenant_id: i64, user_id: ActorId, generation: Generation) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            generation,
        })
    }
}

#[derive(Clone, Copy)]
struct Actor {
    domain: Option<i64>,
    id: ActorId,
    generation: Generation,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            id: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(
        self,
        tenant: i64,
        id: ActorId,
        generation: Generation,
    ) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.id != id
            || self.generation == Generation(0)
            || self.generation != generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
const WRITE: &str = "identity.write";
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    WRITE,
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

#[derive(Clone, Copy)]
struct Writer<'a> {
    id: ActorId,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn authorize(self, actor: Actor, spec: PolicySpec) -> Result<Policy, Denial> {
        let tenant = spec.tenant_id;
        actor.require_direct_user(tenant, self.id, self.generation)?;
        // A second role could contribute unrestricted reach to an OU-only write.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        spec.validate(tenant)?;
        Ok(Policy(spec))
    }
}

/// Classify only verified, user-verifying WebAuthn ceremonies as Passkey or HardwareKey.
#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum Method {
    SmsOtp = 1,
    VoiceOtp = 2,
    Totp = 4,
    Push = 8,
    Passkey = 16,
    HardwareKey = 32,
}

const PHONE: u8 = Method::SmsOtp as u8 | Method::VoiceOtp as u8;
const RESISTANT: u8 = Method::Passkey as u8 | Method::HardwareKey as u8;
const ALL_METHODS: u8 = PHONE | RESISTANT | Method::Totp as u8 | Method::Push as u8;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct PolicySpec {
    pub tenant_id: i64,
    /// Bitwise union of Method discriminants. Removing a method is immediate.
    pub allowed_methods: u8,
    pub require_phishing_resistant_mfa: bool,
    /// Exclusive Unix-second deadlines for phone OTP. Only existing factors
    /// may authenticate during [stop_enrollment_at, cutoff_at).
    pub stop_enrollment_at: i64,
    pub cutoff_at: i64,
    pub ceremony_ttl_secs: i64,
}

impl PolicySpec {
    fn permitted(self) -> u8 {
        if self.require_phishing_resistant_mfa {
            self.allowed_methods & RESISTANT
        } else {
            self.allowed_methods
        }
    }

    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id <= 0
            || self.tenant_id != tenant
            || self.allowed_methods & !ALL_METHODS != 0
            // There must still be a permitted method after the phone cutoff.
            || self.permitted() & !PHONE == 0
            || !(0..=MAX_UNIX_SECONDS).contains(&self.cutoff_at)
            || !(0..=self.cutoff_at).contains(&self.stop_enrollment_at)
            || !(1..=MAX_TTL_SECS).contains(&self.ceremony_ttl_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate(self.tenant_id)?;
        let floor = Self {
            tenant_id: self.tenant_id,
            allowed_methods: self.allowed_methods & live.allowed_methods,
            require_phishing_resistant_mfa: self.require_phishing_resistant_mfa
                || live.require_phishing_resistant_mfa,
            stop_enrollment_at: self.stop_enrollment_at.min(live.stop_enrollment_at),
            cutoff_at: self.cutoff_at.min(live.cutoff_at),
            ceremony_ttl_secs: self.ceremony_ttl_secs.min(live.ceremony_ttl_secs),
        };
        floor.validate(self.tenant_id)?;
        Ok(floor)
    }
}

/// Sealed tenant policy. Policy issuance grants no access to an owner's factors.
#[derive(Clone, Copy)]
pub struct Policy(PolicySpec);

impl Policy {
    pub fn authorize(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        spec: PolicySpec,
    ) -> Result<Self, Denial> {
        Writer {
            id: admin.actor(),
            generation: admin.generation(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .authorize(user.into(), spec)
    }
}

/// Increasing severity. Supply the strongest matching evidence.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Status {
    Active,
    Quarantined,
    Disabled,
    Revoked,
    Locked,
    Compromised,
    Immutable,
    LegalHold,
}

/// The live factor that verified this ceremony, resolved under Live.binding.
#[derive(Clone, Copy)]
pub struct Enrollment {
    pub method: Method,
    pub enrolled_at: i64,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Option<Policy>,
    pub enrollment: Option<Enrollment>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Operation {
    Enroll,
    Authenticate,
}

/// Derive every field from the same verified, operation-bound ceremony.
/// Hash its unique server nonce. Never supply an OTP or phone number.
#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub operation: Operation,
    pub method: Method,
    pub issued_at: i64,
    pub nonce_sha256: [u8; 32],
}

struct Spent {
    digest: Pin,
    issued_at: i64,
}

pub struct Guard {
    binding: Binding,
    terminal: Status,
    held_floor: PolicySpec,
    last_now: i64,
    spent: Vec<Spent>,
}

impl Guard {
    pub fn new(binding: Binding, initial: Policy) -> Result<Self, Denial> {
        initial.0.validate(binding.tenant_id)?;
        Ok(Self {
            binding,
            terminal: Status::Active,
            held_floor: initial.0,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Clockless status observation grants no access. Only terminal evidence sticks.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let strongest = self.terminal.max(live.status);
        let reason = match strongest {
            Status::Active | Status::Quarantined => return Ok(()),
            Status::Disabled => Denial::Disabled,
            Status::Revoked => Denial::Revoked,
            Status::Locked => Denial::Locked,
            Status::Compromised => Denial::Compromised,
            Status::Immutable => Denial::Immutable,
            Status::LegalHold => Denial::LegalHold,
        };
        self.terminal = strongest;
        self.spent = Vec::new();
        Err(reason)
    }

    /// Check at completion using trusted Unix seconds, even for a ceremony
    /// started before the cutoff. Success consumes the ceremony once.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_for(user, live, request, now)
    }

    fn check_for(
        &mut self,
        actor: impl Into<Actor>,
        live: Live,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        let binding = self.binding;
        actor
            .into()
            .require_direct_user(binding.tenant_id, binding.user_id, binding.generation)?;
        if live.status == Status::Quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?.0)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        // A shorter lifetime also expires previously spent ceremonies earlier.
        let expired_through = now
            .checked_sub(floor.ceremony_ttl_secs)
            .ok_or(Denial::InvalidClock)?;
        // Valid restrictions survive a denied method, stale inventory or replay.
        self.held_floor = floor;
        self.last_now = now;
        self.spent.retain(|entry| entry.issued_at > expired_through);

        let bit = request.method as u8;
        let phone = bit & PHONE != 0;
        if floor.permitted() & bit == 0
            || (phone && now >= floor.cutoff_at)
            || (phone && request.operation == Operation::Enroll && now >= floor.stop_enrollment_at)
        {
            return Err(Denial::MethodDenied);
        }
        if request.operation == Operation::Authenticate {
            let factor = live.enrollment.ok_or(Denial::InvalidEnrollment)?;
            if factor.method != request.method
                || !(0..=request.issued_at).contains(&factor.enrolled_at)
                || (phone && factor.enrolled_at >= floor.stop_enrollment_at)
            {
                return Err(Denial::InvalidEnrollment);
            }
        }
        self.consume(request, now)
    }

    fn consume(&mut self, request: Request, now: i64) -> Result<(), Denial> {
        let digest = Pin::new(request.nonce_sha256.into());
        let until = request
            .issued_at
            .checked_add(self.held_floor.ceremony_ttl_secs)
            .ok_or(Denial::InvalidCeremony)?;
        if digest == Pin::new([0; 32].into())
            || !(0..=now).contains(&request.issued_at)
            || now >= until
            || until > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidCeremony);
        }
        let mut replay = Choice::from(0);
        for entry in &self.spent {
            replay |= entry.digest.ct_eq(&digest);
        }
        if bool::from(replay) {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= MAX_SPENT {
            return Err(Denial::AtCapacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Unavailable)?;
        self.spent.push(Spent {
            digest,
            issued_at: request.issued_at,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Method::*;
    use Operation::*;

    const POLICY: PolicySpec = PolicySpec {
        tenant_id: 7,
        allowed_methods: ALL_METHODS,
        require_phishing_resistant_mfa: false,
        stop_enrollment_at: 50,
        cutoff_at: 100,
        ceremony_ttl_secs: 30,
    };

    fn binding() -> Binding {
        Binding::new(7, ActorId::new(8).unwrap(), Generation(9)).unwrap()
    }

    fn owner() -> Actor {
        let b = binding();
        Actor {
            domain: Some(b.tenant_id),
            id: b.user_id,
            generation: b.generation,
            direct: true,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), Policy(POLICY)).unwrap()
    }

    fn live(method: Method) -> Live {
        Live {
            binding: binding(),
            status: Status::Active,
            policy: Some(Policy(POLICY)),
            enrollment: Some(Enrollment {
                method,
                enrolled_at: 0,
            }),
        }
    }

    fn request(method: Method, operation: Operation, issued_at: i64) -> Request {
        Request {
            binding: binding(),
            method,
            operation,
            issued_at,
            nonce_sha256: [1; 32],
        }
    }

    #[test]
    fn foreign_bindings_can_neither_observe_nor_change_latches() {
        let b = binding();
        for tenant in [-1, 0] {
            assert!(Binding::new(tenant, b.user_id, b.generation).is_err());
        }
        assert!(Binding::new(7, b.user_id, Generation(0)).is_err());
        let r = request(Passkey, Authenticate, 0);
        let terminal = Live {
            status: Status::Compromised,
            ..live(Passkey)
        };
        for foreign in [
            Binding { tenant_id: 6, ..b },
            Binding {
                user_id: ActorId::new(7).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(10),
                ..b
            },
        ] {
            let mut g = guard();
            let other = Request {
                binding: foreign,
                ..r
            };
            let evidence = Live {
                binding: foreign,
                ..terminal
            };
            assert_eq!(g.observe(evidence), Err(InvalidBinding));
            assert_eq!(
                g.check_for(owner(), terminal, other, 0),
                Err(InvalidBinding)
            );
            let q = Live {
                status: Status::Quarantined,
                ..terminal
            };
            assert_eq!(g.check_for(owner(), q, other, 0), Err(InvalidBinding));
            assert_eq!(g.check_for(owner(), live(Passkey), r, 0), Ok(()));
            assert_eq!(g.observe(terminal), Err(Compromised));
            assert_eq!(
                g.check_for(owner(), live(Passkey), other, 0),
                Err(InvalidBinding)
            );
            assert_eq!(g.check_for(owner(), evidence, r, 0), Err(InvalidBinding));
        }
    }

    #[test]
    fn clockless_evidence_upgrades_even_on_unauthorized_requests() {
        let mut g = guard();
        let actor = Actor {
            direct: false,
            ..owner()
        };
        let r = request(SmsOtp, Authenticate, 0);
        for (status, reason) in [
            (Status::Disabled, Disabled),
            (Status::Revoked, Revoked),
            (Status::Locked, Locked),
            (Status::Compromised, Compromised),
            (Status::Immutable, Immutable),
            (Status::LegalHold, LegalHold),
        ] {
            let l = Live {
                status,
                policy: None,
                ..live(SmsOtp)
            };
            assert_eq!(g.check_for(actor, l, r, -1), Err(reason));
            assert_eq!(g.observe(live(SmsOtp)), Err(reason));
            assert_eq!(
                g.observe(Live {
                    status: Status::Disabled,
                    ..l
                }),
                Err(reason)
            );
            assert_eq!(g.check_for(owner(), live(SmsOtp), r, 1), Err(reason));
        }
    }

    #[test]
    fn direct_owner_precedes_quarantine_policy_clock_and_inventory() {
        let mut g = guard();
        let r = request(SmsOtp, Authenticate, 0);
        let q = Live {
            status: Status::Quarantined,
            ..live(SmsOtp)
        };
        assert_eq!(g.observe(q), Ok(()));
        for actor in [
            Actor {
                domain: None,
                ..owner()
            },
            Actor {
                domain: Some(8),
                ..owner()
            },
            Actor {
                id: ActorId::new(9).unwrap(),
                ..owner()
            },
            Actor {
                generation: Generation(0),
                ..owner()
            },
            Actor {
                generation: Generation(10),
                ..owner()
            },
            Actor {
                direct: false,
                ..owner()
            },
        ] {
            for l in [
                q,
                Live {
                    policy: None,
                    ..live(SmsOtp)
                },
                Live {
                    enrollment: None,
                    ..live(SmsOtp)
                },
                live(SmsOtp),
            ] {
                for now in [-1, 5] {
                    assert_eq!(g.check_for(actor, l, r, now), Err(Forbidden));
                }
            }
        }
        assert_eq!(g.check_for(owner(), q, r, 0), Err(Quarantined));
        assert_eq!(g.check_for(owner(), live(SmsOtp), r, 0), Ok(()));
    }

    #[test]
    fn grace_is_exclusive_and_only_for_existing_matching_factors() {
        for method in [SmsOtp, VoiceOtp] {
            let mut g = guard();
            let l = live(method);
            let enroll = request(method, Enroll, 49);
            let auth = Request {
                nonce_sha256: [2; 32],
                ..request(method, Authenticate, 98)
            };
            assert_eq!(g.check_for(owner(), l, enroll, 49), Ok(()));
            assert_eq!(g.check_for(owner(), l, enroll, 50), Err(MethodDenied));
            for enrollment in [
                None,
                Some(Enrollment {
                    method: Totp,
                    enrolled_at: 1,
                }),
                Some(Enrollment {
                    method,
                    enrolled_at: -1,
                }),
                Some(Enrollment {
                    method,
                    enrolled_at: 50,
                }),
                Some(Enrollment {
                    method,
                    enrolled_at: 99,
                }),
            ] {
                assert_eq!(
                    g.check_for(owner(), Live { enrollment, ..l }, auth, 99),
                    Err(InvalidEnrollment)
                );
            }
            assert_eq!(g.check_for(owner(), l, auth, 99), Ok(()));
            for op in [Enroll, Authenticate] {
                let before = request(method, op, 99);
                assert_eq!(g.check_for(owner(), l, before, 100), Err(MethodDenied));
            }
            assert_eq!(g.check_for(owner(), l, auth, 99), Err(InvalidClock));
            assert_eq!(
                g.check_for(owner(), live(Passkey), request(Passkey, Enroll, 100), 100),
                Ok(())
            );
        }
    }

    #[test]
    fn removing_either_channel_is_immediate_and_sticky() {
        for (removed, other) in [(SmsOtp, VoiceOtp), (VoiceOtp, SmsOtp)] {
            let strict = PolicySpec {
                allowed_methods: ALL_METHODS & !(removed as u8),
                ..POLICY
            };
            for op in [Enroll, Authenticate] {
                let mut g = guard();
                let r = request(removed, op, 1);
                let l = Live {
                    policy: Some(Policy(strict)),
                    ..live(removed)
                };
                assert_eq!(g.check_for(owner(), l, r, 1), Err(MethodDenied));
                assert_eq!(g.check_for(owner(), live(removed), r, 2), Err(MethodDenied));
                assert_eq!(
                    g.check_for(owner(), live(other), request(other, op, 2), 2),
                    Ok(())
                );
            }
        }
    }

    #[test]
    fn tighter_deadlines_and_ttl_survive_denial_and_stale_reads() {
        let mut g = guard();
        let strict = PolicySpec {
            stop_enrollment_at: 10,
            cutoff_at: 20,
            ceremony_ttl_secs: 5,
            ..POLICY
        };
        let l = Live {
            policy: Some(Policy(strict)),
            ..live(SmsOtp)
        };
        let enroll = request(SmsOtp, Enroll, 10);
        assert_eq!(g.check_for(owner(), l, enroll, 10), Err(MethodDenied));
        assert_eq!(
            g.check_for(owner(), live(VoiceOtp), request(VoiceOtp, Enroll, 11), 11),
            Err(MethodDenied)
        );
        let auth = request(SmsOtp, Authenticate, 15);
        assert_eq!(g.check_for(owner(), live(SmsOtp), auth, 19), Ok(()));
        assert_eq!(
            g.check_for(owner(), live(SmsOtp), auth, 20),
            Err(MethodDenied)
        );
        assert_eq!(
            g.check_for(owner(), live(Totp), request(Totp, Authenticate, 15), 20),
            Err(InvalidCeremony)
        );
        assert!(g.held_floor == strict);
    }

    #[test]
    fn phishing_resistance_overrides_grace_and_survives_looser_policy() {
        let strict = PolicySpec {
            require_phishing_resistant_mfa: true,
            ..POLICY
        };
        for op in [Enroll, Authenticate] {
            for method in [SmsOtp, VoiceOtp, Totp, Push, Passkey, HardwareKey] {
                let mut g = guard();
                let l = Live {
                    policy: Some(Policy(strict)),
                    ..live(Push)
                };
                assert_eq!(
                    g.check_for(owner(), l, request(Push, op, 0), 0),
                    Err(MethodDenied)
                );
                let expected = match method {
                    Passkey | HardwareKey => Ok(()),
                    _ => Err(MethodDenied),
                };
                assert_eq!(
                    g.check_for(owner(), live(method), request(method, op, 1), 1),
                    expected
                );
                assert!(g.held_floor == strict);
            }
        }
    }

    #[test]
    fn disjoint_policies_never_change_floor_clock_or_spent_entries() {
        for (held, next) in [
            (RESISTANT, Totp as u8),
            (Passkey as u8 | Push as u8, HardwareKey as u8 | Push as u8),
        ] {
            let initial = PolicySpec {
                allowed_methods: held,
                require_phishing_resistant_mfa: true,
                ..POLICY
            };
            let disjoint = PolicySpec {
                allowed_methods: next,
                cutoff_at: 60,
                ..POLICY
            };
            assert_eq!(disjoint.validate(7), Ok(()));
            let mut g = Guard::new(binding(), Policy(initial)).unwrap();
            let r = request(Passkey, Authenticate, 1);
            let l = live(Passkey);
            assert_eq!(g.check_for(owner(), l, r, 1), Ok(()));
            let bad = Live {
                policy: Some(Policy(disjoint)),
                ..l
            };
            assert_eq!(g.check_for(owner(), bad, r, 100), Err(InvalidPolicy));
            assert!(g.held_floor == initial);
            assert_eq!(g.last_now, 1);
            assert_eq!(g.check_for(owner(), l, r, 2), Err(Replay));
        }
    }

    #[test]
    fn malformed_policy_and_bad_clocks_cannot_poison_state() {
        let mut g = guard();
        let r = request(VoiceOtp, Authenticate, 1);
        let l = live(VoiceOtp);
        assert_eq!(g.check_for(owner(), l, r, 1), Ok(()));
        assert_eq!(
            g.check_for(owner(), Live { policy: None, ..l }, r, 200),
            Err(InvalidPolicy)
        );
        for spec in [
            PolicySpec {
                tenant_id: 8,
                ..POLICY
            },
            PolicySpec {
                allowed_methods: 0,
                ..POLICY
            },
            PolicySpec {
                allowed_methods: PHONE,
                ..POLICY
            },
            PolicySpec {
                allowed_methods: u8::MAX,
                ..POLICY
            },
            PolicySpec {
                require_phishing_resistant_mfa: true,
                allowed_methods: Totp as u8,
                ..POLICY
            },
            PolicySpec {
                stop_enrollment_at: -1,
                ..POLICY
            },
            PolicySpec {
                stop_enrollment_at: 101,
                ..POLICY
            },
            PolicySpec {
                cutoff_at: -1,
                ..POLICY
            },
            PolicySpec {
                cutoff_at: i64::MAX,
                ..POLICY
            },
            PolicySpec {
                ceremony_ttl_secs: 0,
                ..POLICY
            },
            PolicySpec {
                ceremony_ttl_secs: MAX_TTL_SECS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                Guard::new(binding(), Policy(spec)).err(),
                Some(InvalidPolicy)
            );
            let bad = Live {
                policy: Some(Policy(spec)),
                ..l
            };
            assert_eq!(g.check_for(owner(), bad, r, 200), Err(InvalidPolicy));
        }
        let strict = PolicySpec {
            require_phishing_resistant_mfa: true,
            ..POLICY
        };
        for now in [i64::MIN, -1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            let tighter = Live {
                policy: Some(Policy(strict)),
                ..l
            };
            assert_eq!(g.check_for(owner(), tighter, r, now), Err(InvalidClock));
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(g.last_now, 1);
        assert_eq!(g.check_for(owner(), l, r, 2), Err(Replay));
    }

    #[test]
    fn shorter_lifetime_reclaims_spent_ceremonies_without_reviving_them() {
        let mut g = guard();
        let r = request(Passkey, Authenticate, 0);
        let l = live(Passkey);
        assert_eq!(g.check_for(owner(), l, r, 0), Ok(()));
        let strict = PolicySpec {
            ceremony_ttl_secs: 5,
            ..POLICY
        };
        let tighter = Live {
            policy: Some(Policy(strict)),
            ..l
        };
        assert_eq!(g.check_for(owner(), tighter, r, 4), Err(Replay));
        assert_eq!(g.check_for(owner(), l, r, 5), Err(InvalidCeremony));
        assert!(g.spent.is_empty());
    }

    #[test]
    fn reject_invalid_ceremonies_and_bound_replay_per_owner_until_expiry() {
        let mut g = guard();
        let l = live(Totp);
        let r = request(Totp, Enroll, 0);
        for invalid in [
            Request { issued_at: -1, ..r },
            Request { issued_at: 1, ..r },
            Request {
                issued_at: i64::MAX,
                ..r
            },
            Request {
                nonce_sha256: [0; 32],
                ..r
            },
        ] {
            assert_eq!(g.check_for(owner(), l, invalid, 0), Err(InvalidCeremony));
        }
        for i in 1..=MAX_SPENT {
            let unique = Request {
                nonce_sha256: [u8::try_from(i).unwrap(); 32],
                ..r
            };
            assert_eq!(g.check_for(owner(), l, unique, 0), Ok(()));
        }
        let other = Binding {
            generation: Generation(10),
            ..binding()
        };
        let mut fresh = Guard::new(other, Policy(POLICY)).unwrap();
        assert_eq!(
            fresh.check_for(
                Actor {
                    generation: other.generation,
                    ..owner()
                },
                Live {
                    binding: other,
                    ..l
                },
                Request {
                    binding: other,
                    ..r
                },
                0,
            ),
            Ok(())
        );
        let next = Request {
            nonce_sha256: [255; 32],
            issued_at: 29,
            ..r
        };
        assert_eq!(g.check_for(owner(), l, next, 29), Err(AtCapacity));
        assert_eq!(g.check_for(owner(), l, r, 29), Err(Replay));
        assert_eq!(g.check_for(owner(), l, r, 30), Err(InvalidCeremony));
        assert_eq!(g.check_for(owner(), l, next, 30), Ok(()));
        assert_eq!(g.spent.len(), 1);
    }

    #[test]
    fn writer_requires_exact_security_permissions_and_own_session_generation() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(
            canonical,
            SECURITY_PERMISSIONS
                .iter()
                .copied()
                .map(String::from)
                .collect()
        );
        let actor = Actor {
            id: ActorId::new(12).unwrap(),
            generation: Generation(13),
            ..owner()
        };
        let security = BTreeSet::from(["security".to_owned()]);
        let writer = Writer {
            id: actor.id,
            generation: actor.generation,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&security),
            permissions: &canonical,
        };
        let policy = writer.authorize(actor, POLICY).unwrap();
        assert!(Guard::new(binding(), policy).is_ok());
        let mixed = BTreeSet::from(["security".to_owned(), "system".to_owned()]);
        let invalid = PolicySpec {
            allowed_methods: 0,
            ..POLICY
        };
        assert_eq!(writer.authorize(actor, invalid).err(), Some(InvalidPolicy));
        for bad in [
            Writer {
                id: owner().id,
                ..writer
            },
            Writer {
                generation: binding().generation,
                ..writer
            },
            Writer {
                admin_scope: None,
                ..writer
            },
            Writer {
                admin_scope: Some(8),
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer { roles: 2, ..writer },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer {
                global: true,
                ..writer
            },
            Writer {
                classes: None,
                ..writer
            },
            Writer {
                classes: Some(&mixed),
                ..writer
            },
        ] {
            assert_eq!(bad.authorize(actor, invalid).err(), Some(Forbidden));
        }
        for bad in [
            Actor {
                domain: None,
                ..actor
            },
            Actor {
                domain: Some(8),
                ..actor
            },
            Actor {
                direct: false,
                ..actor
            },
            Actor {
                generation: Generation(0),
                ..actor
            },
        ] {
            let same_session = Writer {
                generation: bad.generation,
                ..writer
            };
            assert_eq!(same_session.authorize(bad, POLICY).err(), Some(Forbidden));
        }
        for permissions in [
            BTreeSet::from(["users.read".into()]),
            BTreeSet::from([WRITE.into(), "users.impersonate".into()]),
            BTreeSet::from([WRITE.into(), "users.create".into()]),
            BTreeSet::from([WRITE.into(), "identity.write.extra".into()]),
        ] {
            assert_eq!(
                Writer {
                    permissions: &permissions,
                    ..writer
                }
                .authorize(actor, POLICY)
                .err(),
                Some(Forbidden)
            );
        }
    }
}
