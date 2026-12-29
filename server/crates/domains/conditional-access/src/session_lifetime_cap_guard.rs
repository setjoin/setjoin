//! Serialize access and continuous-access events through one guard per issued
//! session generation. Supply fresh server evidence, never client assertions.
//! The host owns durable fences and must not recreate a guard on refresh or
//! after losing its state. Require a fresh sign-in and binding in that case.
//! Times are trusted, nondecreasing seconds. All deadlines are exclusive.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use sha2::{digest::CtOutput, Digest, Sha256};

pub const MAX_IDLE_SECS: i64 = 86_400;
pub const MAX_ABSOLUTE_SECS: i64 = 30 * 86_400;

/// Resolve independently for each observation. Retain only a constant-time
/// comparable fingerprint of the decoded 16-byte session identifier.
#[derive(Clone, PartialEq, Eq)]
pub struct Binding {
    tenant_id: i64,
    user_id: i64,
    session_id: CtOutput<Sha256>,
    generation: u64,
    device_id: i64,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        user_id: i64,
        session_id: [u8; 16],
        generation: u64,
        device_id: i64,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || user_id <= 0 || generation == 0 || device_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        let session_id = CtOutput::new(Sha256::digest(session_id));
        if session_id == CtOutput::new(Sha256::digest([0; 16])) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            user_id,
            session_id,
            generation,
            device_id,
        })
    }
}

/// A fresh projection of the sealed principal for this access.
pub struct Actor {
    tenant_id: Option<i64>,
    user_id: i64,
    generation: u64,
    direct: bool,
}

impl Actor {
    pub fn from_principal(user: &UserPrincipal) -> Self {
        Self {
            tenant_id: user.domain_id(),
            user_id: user.user().get(),
            generation: user.generation().0,
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }

    fn require_direct_user(&self, binding: &Binding) -> Result<(), Denial> {
        if !self.direct
            || self.tenant_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub idle_secs: i64,
    pub absolute_secs: i64,
}

impl Limits {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_IDLE_SECS).contains(&self.idle_secs)
            || !(1..=MAX_ABSOLUTE_SECS).contains(&self.absolute_secs)
            || self.idle_secs > self.absolute_secs
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn stricter(self, other: Self) -> Self {
        Self {
            idle_secs: self.idle_secs.min(other.idle_secs),
            absolute_secs: self.absolute_secs.min(other.absolute_secs),
        }
    }
}

/// Both ceilings are mandatory. Resolve the current risk tier for this
/// binding on the server. Missing tier or policy means Evidence::Unavailable.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub tenant: Limits,
    pub risk_tier: Limits,
}

impl Policy {
    fn effective(self, binding: &Binding) -> Result<Limits, Denial> {
        if self.tenant_id != binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        self.tenant.validate()?;
        self.risk_tier.validate()?;
        Ok(self.tenant.stricter(self.risk_tier))
    }
}

/// Trusted events about the original binding. A different device presenting
/// a session is a mismatch. Only an authoritative change fences the old device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    SignedOut,
    Revoked,
    Compromised,
    DeviceChanged,
}

/// Stop delivery requires neither a surviving principal nor a usable policy.
/// Administrative revocations come from the existing authorized revoke path.
pub enum Evidence {
    Stopped(Stop),
    Unavailable,
    Active(Actor, Policy),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Check continuous access without resetting inactivity.
    Check,
    /// Only for verified user activity. Request one full idle window.
    Renew,
}

/// Internal diagnostics only. Return a uniform denial to clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    InvalidPolicy,
    InvalidClock,
    Overflow,
    Stopped(Stop),
    IdleExpired,
    AbsoluteExpired,
    BeyondAbsoluteCap,
}

pub struct SessionLifetimeCapGuard {
    binding: Binding,
    issued_at: i64,
    last_activity: i64,
    last_check: i64,
    limits: Limits,
    closed: Option<Denial>,
}

fn deadline(base: i64, seconds: i64) -> Result<i64, Denial> {
    base.checked_add(seconds).ok_or(Denial::Overflow)
}

impl SessionLifetimeCapGuard {
    /// Only at initial issuance, following successful authentication.
    pub fn issue(binding: Binding, actor: Actor, policy: Policy, now: i64) -> Result<Self, Denial> {
        actor.require_direct_user(&binding)?;
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        let limits = policy.effective(&binding)?;
        deadline(now, limits.absolute_secs)?;
        Ok(Self {
            binding,
            issued_at: now,
            last_activity: now,
            last_check: now,
            limits,
            closed: None,
        })
    }

    /// Return the exclusive deadline for this admission. Recheck on every
    /// use. Neither polling nor a rejected renewal counts as user activity.
    pub fn evaluate(
        &mut self,
        binding: &Binding,
        evidence: Evidence,
        action: Action,
        now: i64,
    ) -> Result<i64, Denial> {
        // A foreign event can neither poison nor inspect this session.
        if binding != &self.binding {
            return Err(Denial::BindingMismatch);
        }
        // Even a previously timed-out session must retain a matching stop.
        if let Evidence::Stopped(stop) = evidence {
            if !matches!(self.closed, Some(Denial::Stopped(_))) {
                self.closed = Some(Denial::Stopped(stop));
            }
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        let Evidence::Active(actor, policy) = evidence else {
            return Err(Denial::Forbidden);
        };
        actor.require_direct_user(binding)?;
        if now < self.last_check {
            return Err(Denial::InvalidClock);
        }
        // Tightening applies to the original anchors. A later policy or
        // risk downgrade cannot buy back time for this generation.
        let limits = self.limits.stricter(policy.effective(binding)?);
        let absolute = deadline(self.issued_at, limits.absolute_secs)?;
        let idle = deadline(self.last_activity, limits.idle_secs)?;
        if now >= absolute {
            self.closed = Some(Denial::AbsoluteExpired);
            return Err(Denial::AbsoluteExpired);
        }
        if now >= idle {
            self.closed = Some(Denial::IdleExpired);
            return Err(Denial::IdleExpired);
        }
        // A renewal overflow leaves the clock and activity unchanged, but
        // cannot undo a validated tightening of the existing session.
        self.limits = limits;
        let expires_at = match action {
            Action::Check => idle.min(absolute),
            Action::Renew => deadline(now, limits.idle_secs)?,
        };
        self.last_check = now;
        if expires_at > absolute {
            return Err(Denial::BeyondAbsoluteCap);
        }
        if action == Action::Renew {
            self.last_activity = now;
        }
        Ok(expires_at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Check, Renew};
    use Denial::*;

    fn binding() -> Binding {
        Binding::new(1, 2, [3; 16], 4, 5).unwrap()
    }

    fn actor() -> Actor {
        Actor {
            tenant_id: Some(1),
            user_id: 2,
            generation: 4,
            direct: true,
        }
    }

    fn limits(idle_secs: i64, absolute_secs: i64) -> Limits {
        Limits {
            idle_secs,
            absolute_secs,
        }
    }

    fn policy() -> Policy {
        Policy {
            tenant_id: 1,
            tenant: limits(10, 40),
            risk_tier: limits(15, 25),
        }
    }

    fn active() -> Evidence {
        Evidence::Active(actor(), policy())
    }

    fn issue(now: i64) -> SessionLifetimeCapGuard {
        SessionLifetimeCapGuard::issue(binding(), actor(), policy(), now).unwrap()
    }

    #[test]
    fn foreign_evidence_cannot_observe_or_install_a_stop() {
        for other in [
            Binding::new(6, 2, [3; 16], 4, 5),
            Binding::new(1, 6, [3; 16], 4, 5),
            Binding::new(1, 2, [6; 16], 4, 5),
            Binding::new(1, 2, [3; 16], 6, 5),
            Binding::new(1, 2, [3; 16], 4, 6),
        ] {
            let other = other.unwrap();
            let mut guard = issue(0);
            let stop = Evidence::Stopped(Stop::Compromised);
            assert_eq!(
                guard.evaluate(&other, stop, Check, -1),
                Err(BindingMismatch)
            );
            assert_eq!(
                guard.evaluate(&other, active(), Renew, 9),
                Err(BindingMismatch)
            );
            assert_eq!(guard.evaluate(&binding(), active(), Check, 0), Ok(10));
            let stop = Evidence::Stopped(Stop::Revoked);
            assert_eq!(
                guard.evaluate(&binding(), stop, Check, 1),
                Err(Stopped(Stop::Revoked))
            );
            assert_eq!(
                guard.evaluate(&other, active(), Check, 1),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn rejects_incomplete_bindings_and_non_owner_access() {
        for invalid in [
            Binding::new(-1, 2, [3; 16], 4, 5),
            Binding::new(1, 0, [3; 16], 4, 5),
            Binding::new(1, 2, [0; 16], 4, 5),
            Binding::new(1, 2, [3; 16], 0, 5),
            Binding::new(1, 2, [3; 16], 4, 0),
        ] {
            assert!(matches!(invalid, Err(BindingMismatch)));
        }
        let mut guard = issue(0);
        for unauthorized in [
            Actor {
                direct: false,
                ..actor()
            },
            Actor {
                tenant_id: None,
                ..actor()
            },
            Actor {
                tenant_id: Some(2),
                ..actor()
            },
            Actor {
                user_id: 1,
                ..actor()
            },
            Actor {
                generation: 5,
                ..actor()
            },
        ] {
            let denied = Evidence::Active(unauthorized, policy());
            assert_eq!(guard.evaluate(&binding(), denied, Renew, 9), Err(Forbidden));
        }
        let foreign = Evidence::Active(
            actor(),
            Policy {
                tenant_id: 9,
                ..policy()
            },
        );
        assert_eq!(
            guard.evaluate(&binding(), foreign, Renew, 9),
            Err(BindingMismatch)
        );
        assert_eq!(
            guard.evaluate(&binding(), Evidence::Unavailable, Renew, 9),
            Err(Forbidden)
        );
        assert_eq!(guard.evaluate(&binding(), active(), Check, 0), Ok(10));
    }

    #[test]
    fn stops_preempt_clock_policy_and_nonterminal_state_permanently() {
        for stop in [
            Stop::SignedOut,
            Stop::Revoked,
            Stop::Compromised,
            Stop::DeviceChanged,
        ] {
            for now in [-1, 99, 100, 110, 125, i64::MAX] {
                let mut guard = issue(100);
                let expected = Err(Stopped(stop));
                assert_eq!(
                    guard.evaluate(&binding(), Evidence::Stopped(stop), Renew, now),
                    expected
                );
                assert_eq!(
                    guard.evaluate(&binding(), Evidence::Unavailable, Check, -1),
                    expected
                );
                let invalid = Evidence::Active(
                    actor(),
                    Policy {
                        tenant_id: 0,
                        ..policy()
                    },
                );
                assert_eq!(guard.evaluate(&binding(), invalid, Check, 0), expected);
                assert_eq!(guard.evaluate(&binding(), active(), Renew, 101), expected);
            }
        }
    }

    #[test]
    fn timeout_does_not_discard_later_stop_evidence() {
        let mut guard = issue(0);
        assert_eq!(
            guard.evaluate(&binding(), active(), Check, 10),
            Err(IdleExpired)
        );
        let stop = Evidence::Stopped(Stop::SignedOut);
        assert_eq!(
            guard.evaluate(&binding(), stop, Check, -1),
            Err(Stopped(Stop::SignedOut))
        );
        assert_eq!(
            guard.evaluate(&binding(), active(), Renew, 0),
            Err(Stopped(Stop::SignedOut))
        );
    }

    #[test]
    fn checks_never_slide_and_idle_expiry_is_exclusive() {
        let mut guard = issue(0);
        for now in [0, 1, 9, 9] {
            assert_eq!(guard.evaluate(&binding(), active(), Check, now), Ok(10));
        }
        assert_eq!(
            guard.evaluate(&binding(), active(), Renew, 10),
            Err(IdleExpired)
        );
        assert_eq!(
            guard.evaluate(&binding(), active(), Check, 9),
            Err(IdleExpired)
        );
    }

    #[test]
    fn each_ceiling_wins_independently_and_renewal_cannot_cross_the_cap() {
        let original = policy();
        for p in [
            original,
            Policy {
                tenant: original.risk_tier,
                risk_tier: original.tenant,
                ..original
            },
        ] {
            let mut guard = SessionLifetimeCapGuard::issue(binding(), actor(), p, 100).unwrap();
            let live = || Evidence::Active(actor(), p);
            assert_eq!(guard.evaluate(&binding(), live(), Check, 100), Ok(110));
            assert_eq!(guard.evaluate(&binding(), live(), Renew, 109), Ok(119));
            assert_eq!(guard.evaluate(&binding(), live(), Renew, 115), Ok(125));
            assert_eq!(
                guard.evaluate(&binding(), live(), Renew, 116),
                Err(BeyondAbsoluteCap)
            );
            assert_eq!(guard.evaluate(&binding(), live(), Check, 124), Ok(125));
            assert_eq!(
                guard.evaluate(&binding(), live(), Renew, 125),
                Err(AbsoluteExpired)
            );
            assert_eq!(
                guard.evaluate(&binding(), live(), Check, 124),
                Err(AbsoluteExpired)
            );
        }
    }

    #[test]
    fn tighter_policy_uses_original_anchors_and_denied_renewal_never_slides() {
        let mut guard = issue(100);
        assert_eq!(guard.evaluate(&binding(), active(), Renew, 105), Ok(115));
        let strict = Policy {
            risk_tier: limits(6, 12),
            ..policy()
        };
        let evidence = Evidence::Active(actor(), strict);
        assert_eq!(
            guard.evaluate(&binding(), evidence, Renew, 110),
            Err(BeyondAbsoluteCap)
        );
        assert_eq!(
            guard.evaluate(&binding(), active(), Check, 109),
            Err(InvalidClock)
        );
        assert_eq!(guard.evaluate(&binding(), active(), Check, 110), Ok(111));
        assert_eq!(
            guard.evaluate(&binding(), active(), Check, 111),
            Err(IdleExpired)
        );

        let mut guard = issue(100);
        assert_eq!(guard.evaluate(&binding(), active(), Renew, 109), Ok(119));
        let evidence = Evidence::Active(actor(), strict);
        assert_eq!(guard.evaluate(&binding(), evidence, Check, 110), Ok(112));
        assert_eq!(
            guard.evaluate(&binding(), active(), Check, 112),
            Err(AbsoluteExpired)
        );
    }

    #[test]
    fn reject_malformed_limits_even_if_the_other_ceiling_is_stricter() {
        let max = limits(MAX_IDLE_SECS, MAX_ABSOLUTE_SECS);
        let valid = Policy {
            tenant: max,
            risk_tier: max,
            ..policy()
        };
        assert!(SessionLifetimeCapGuard::issue(binding(), actor(), valid, 0).is_ok());
        let mut guard = issue(0);
        for invalid in [
            limits(0, 10),
            limits(-1, 10),
            limits(MAX_IDLE_SECS + 1, MAX_ABSOLUTE_SECS),
            limits(10, 0),
            limits(1, -1),
            limits(1, MAX_ABSOLUTE_SECS + 1),
            limits(11, 10),
        ] {
            for p in [
                Policy {
                    tenant: invalid,
                    ..policy()
                },
                Policy {
                    risk_tier: invalid,
                    ..policy()
                },
            ] {
                assert!(matches!(
                    SessionLifetimeCapGuard::issue(binding(), actor(), p, 0),
                    Err(InvalidPolicy)
                ));
                let evidence = Evidence::Active(actor(), p);
                assert_eq!(
                    guard.evaluate(&binding(), evidence, Renew, 9),
                    Err(InvalidPolicy)
                );
            }
        }
        assert_eq!(guard.evaluate(&binding(), active(), Check, 0), Ok(10));
    }

    #[test]
    fn renewal_overflow_cannot_restore_a_looser_absolute_cap() {
        let start = i64::MAX - 25;
        let mut guard = issue(start);
        let key = binding();
        assert_eq!(
            guard.evaluate(&key, active(), Renew, start + 9),
            Ok(start + 19)
        );
        let strict = Policy {
            risk_tier: limits(10, 17),
            ..policy()
        };
        assert_eq!(
            guard.evaluate(&key, Evidence::Active(actor(), strict), Renew, start + 16),
            Err(Overflow)
        );
        assert_eq!(
            guard.evaluate(&key, active(), Check, start + 17),
            Err(AbsoluteExpired)
        );
    }

    #[test]
    fn invalid_clocks_and_overflow_leave_activity_and_clock_unchanged() {
        assert!(matches!(
            SessionLifetimeCapGuard::issue(binding(), actor(), policy(), -1),
            Err(InvalidClock)
        ));
        assert!(matches!(
            SessionLifetimeCapGuard::issue(binding(), actor(), policy(), i64::MAX - 24),
            Err(Overflow)
        ));
        let mut guard = issue(i64::MAX - 25);
        let mut renew = |now| guard.evaluate(&binding(), active(), Renew, now);
        assert_eq!(renew(-1), Err(InvalidClock));
        assert_eq!(renew(i64::MAX - 16), Ok(i64::MAX - 6));
        assert_eq!(renew(i64::MAX - 17), Err(InvalidClock));
        assert_eq!(renew(i64::MAX - 9), Err(Overflow));
        assert_eq!(renew(i64::MAX - 10), Ok(i64::MAX));
        assert_eq!(renew(i64::MAX), Err(AbsoluteExpired));
    }
}
