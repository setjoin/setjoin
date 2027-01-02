//! Serialize sign-ins and lifecycle events through one guard per session
//! generation. Use fresh server evidence for the same verified sign-in.
//! Only a successful evaluation passes this gate. The host must persist
//! revocation and restore the floor and terminal state before reuse after
//! restart, or require a fresh session. Never log the inputs.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
pub use setjoin_authz::session_step_up_guard::SessionStatus;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};

// Last Unix second of year 9999, as in the impossible travel guard.
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Resolve independently from the session authority on every observation.
#[derive(Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    session_id: CtOutput<Sha256>,
    generation: Generation,
}

impl Binding {
    /// Supply the decoded session identifier. Retain only its fingerprint.
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        session_id: [u8; 16],
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        let session_id = CtOutput::new(Sha256::digest(session_id));
        if session_id == CtOutput::new(Sha256::digest([0; 16]))
            || session_id == CtOutput::new([0; 32].into())
        {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            user_id,
            session_id,
            generation,
        })
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum RiskTier {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskTier {
    // Keep the inclusive upper bounds of policy::eval::risk_score. Compare
    // fractional scores directly so rounding cannot lower a requirement.
    fn from_score(score: f64) -> Result<Self, Denial> {
        if !score.is_finite() || score.is_sign_negative() || score > 100.0 {
            return Err(Denial::InvalidScore);
        }
        Ok(if score <= 20.0 {
            Self::Low
        } else if score <= 50.0 {
            Self::Medium
        } else if score <= 80.0 {
            Self::High
        } else {
            Self::Critical
        })
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub minimum_tier: RiskTier,
}

/// Verified MFA for this ceremony only. Use None for password-only,
/// recovery, missing or unverified methods.
#[derive(Clone, Copy)]
pub enum Mfa {
    None,
    Totp,
    Fido2,
    Passkey,
}

/// Trusted facts for one bound sign-in. Missing policy fails closed.
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: SessionStatus,
    pub policy: Option<Policy>,
    pub score: f64,
    pub mfa: Mfa,
}

/// Fixed internal codes. Return a uniform denial to the client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidScore,
    MfaRequired,
    PhishingResistantMfaRequired,
    /// Deny and ensure durable revocation of this session, even on retry.
    RevokeSession,
}

struct Actor {
    tenant_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            tenant_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: &Binding) -> Result<(), Denial> {
        if self.tenant_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct RiskSignInStepUpGuard {
    binding: Binding,
    held_floor: RiskTier,
    last_now: i64,
    revoked: bool,
}

impl RiskSignInStepUpGuard {
    pub fn new(binding: Binding) -> Self {
        Self {
            binding,
            held_floor: RiskTier::Low,
            last_now: 0,
            revoked: false,
        }
    }

    /// Deliver authoritative events even without a principal, policy or
    /// usable clock. Success here grants no access.
    pub fn observe(&mut self, binding: &Binding, status: SessionStatus) -> Result<(), Denial> {
        if binding != &self.binding {
            return Err(Denial::BindingMismatch);
        }
        if self.revoked || matches!(status, SessionStatus::Revoked | SessionStatus::Compromised) {
            self.revoked = true;
            return Err(Denial::RevokeSession);
        }
        if status != SessionStatus::ActiveDirectUser {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Supply the sealed principal from this sign-in and trusted Unix seconds.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(user.into(), live, now)
    }

    fn check(&mut self, actor: Actor, live: Live<'_>, now: i64) -> Result<(), Denial> {
        let active = match self.observe(live.binding, live.status) {
            Ok(()) => true,
            Err(Denial::Forbidden) => false,
            Err(reason) => return Err(reason),
        };
        actor.require_direct_user(live.binding)?;
        let score = RiskTier::from_score(live.score);
        let minimum = live
            .policy
            .filter(|policy| policy.tenant_id == self.binding.tenant_id)
            .map(|policy| policy.minimum_tier);

        // Either trusted source can independently require revocation. A
        // broken clock or missing second source cannot cancel that evidence.
        let floor = match (score, minimum) {
            (Ok(RiskTier::Critical), _) | (_, Some(RiskTier::Critical)) => RiskTier::Critical,
            _ if !active => return Err(Denial::Forbidden),
            (score, minimum) => {
                if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
                    return Err(Denial::InvalidClock);
                }
                let minimum = minimum.ok_or(Denial::InvalidPolicy)?;
                // Retain a valid increase even when MFA falls short.
                self.held_floor = self.held_floor.max(minimum).max(score?);
                self.last_now = now;
                self.held_floor
            }
        };
        match floor {
            RiskTier::Low => Ok(()),
            RiskTier::Medium => match live.mfa {
                Mfa::None => Err(Denial::MfaRequired),
                Mfa::Totp | Mfa::Fido2 | Mfa::Passkey => Ok(()),
            },
            RiskTier::High => match live.mfa {
                Mfa::Fido2 | Mfa::Passkey => Ok(()),
                Mfa::None | Mfa::Totp => Err(Denial::PhishingResistantMfaRequired),
            },
            RiskTier::Critical => {
                self.revoked = true;
                Err(Denial::RevokeSession)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use SessionStatus::{ActiveDirectUser, Compromised, Ineligible, Revoked};

    fn user(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn direct() -> Actor {
        Actor {
            tenant_id: Some(7),
            user_id: user(2),
            generation: Generation(3),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn binding() -> Binding {
        Binding::new(7, user(2), [1; 16], Generation(3)).unwrap()
    }

    fn guard() -> RiskSignInStepUpGuard {
        RiskSignInStepUpGuard::new(binding())
    }

    fn policy(minimum_tier: RiskTier) -> Policy {
        Policy {
            tenant_id: 7,
            minimum_tier,
        }
    }

    fn live(binding: &Binding, score: f64, mfa: Mfa) -> Live<'_> {
        Live {
            binding,
            status: ActiveDirectUser,
            policy: Some(policy(RiskTier::Low)),
            score,
            mfa,
        }
    }

    #[test]
    fn invalid_bindings_are_unusable() {
        for (tenant, session, generation) in [
            (0, [1; 16], Generation(3)),
            (-1, [1; 16], Generation(3)),
            (7, [0; 16], Generation(3)),
            (7, [1; 16], Generation(0)),
        ] {
            assert!(matches!(
                Binding::new(tenant, user(2), session, generation),
                Err(BindingMismatch)
            ));
        }
    }

    #[test]
    fn only_the_matching_direct_principal_can_raise_the_floor() {
        let mut guard = guard();
        for actor in [
            Actor {
                tenant_id: None,
                ..direct()
            },
            Actor {
                tenant_id: Some(8),
                ..direct()
            },
            Actor {
                user_id: user(4),
                ..direct()
            },
            Actor {
                generation: Generation(0),
                ..direct()
            },
            Actor {
                generation: Generation(4),
                ..direct()
            },
            Actor {
                guest: true,
                ..direct()
            },
            Actor {
                impersonated: true,
                ..direct()
            },
            Actor {
                agent: true,
                ..direct()
            },
        ] {
            assert_eq!(
                guard.check(actor, live(&binding(), 80.0, Mfa::Passkey), 10),
                Err(Forbidden)
            );
        }
        assert_eq!(
            guard.check(direct(), live(&binding(), 0.0, Mfa::None), 0),
            Ok(())
        );
    }

    #[test]
    fn foreign_observations_cannot_set_or_discover_the_latch() {
        for other in [
            Binding::new(8, user(2), [1; 16], Generation(3)).unwrap(),
            Binding::new(7, user(4), [1; 16], Generation(3)).unwrap(),
            Binding::new(7, user(2), [2; 16], Generation(3)).unwrap(),
            Binding::new(7, user(2), [1; 16], Generation(4)).unwrap(),
        ] {
            let mut guard = guard();
            assert_eq!(guard.observe(&other, Compromised), Err(BindingMismatch));
            assert_eq!(
                guard.check(direct(), live(&other, 100.0, Mfa::Passkey), 1),
                Err(BindingMismatch)
            );
            assert_eq!(guard.observe(&binding(), Ineligible), Err(Forbidden));
            assert_eq!(
                guard.check(direct(), live(&binding(), 0.0, Mfa::None), 0),
                Ok(())
            );
            assert_eq!(guard.observe(&binding(), Revoked), Err(RevokeSession));
            assert_eq!(
                guard.observe(&other, ActiveDirectUser),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn terminal_events_precede_principal_clock_policy_and_score() {
        for status in [Revoked, Compromised] {
            let mut guard = guard();
            let key = binding();
            let event = Live {
                status,
                policy: None,
                ..live(&key, f64::NAN, Mfa::None)
            };
            let guest = Actor {
                guest: true,
                ..direct()
            };
            assert_eq!(guard.check(guest, event, -1), Err(RevokeSession));
            assert_eq!(guard.observe(&key, Ineligible), Err(RevokeSession));
            assert_eq!(
                guard.check(direct(), live(&key, 0.0, Mfa::Passkey), -1),
                Err(RevokeSession)
            );
            assert_eq!(
                guard.check(direct(), live(&key, 0.0, Mfa::Fido2), 1),
                Err(RevokeSession)
            );
        }
    }

    #[test]
    fn exact_score_boundaries_and_verified_methods() {
        for (score, without_mfa) in [
            (0.0, Ok(())),
            (20.0, Ok(())),
            (20.0_f64.next_up(), Err(MfaRequired)),
            (50.0, Err(MfaRequired)),
            (50.0_f64.next_up(), Err(PhishingResistantMfaRequired)),
            (80.0, Err(PhishingResistantMfaRequired)),
        ] {
            assert_eq!(
                guard().check(direct(), live(&binding(), score, Mfa::None), 0),
                without_mfa
            );
            let totp = if score <= 50.0 {
                Ok(())
            } else {
                Err(PhishingResistantMfaRequired)
            };
            assert_eq!(
                guard().check(direct(), live(&binding(), score, Mfa::Totp), 0),
                totp
            );
            for method in [Mfa::Fido2, Mfa::Passkey] {
                assert_eq!(
                    guard().check(direct(), live(&binding(), score, method), 0),
                    Ok(())
                );
            }
        }
    }

    #[test]
    fn critical_from_either_source_revokes_even_with_strong_mfa() {
        for (score, minimum) in [
            (80.0_f64.next_up(), RiskTier::Low),
            (100.0, RiskTier::Low),
            (0.0, RiskTier::Critical),
        ] {
            for method in [Mfa::None, Mfa::Totp, Mfa::Fido2, Mfa::Passkey] {
                let mut guard = guard();
                let key = binding();
                let event = Live {
                    policy: Some(policy(minimum)),
                    ..live(&key, score, method)
                };
                assert_eq!(guard.check(direct(), event, 0), Err(RevokeSession));
                assert_eq!(guard.observe(&key, ActiveDirectUser), Err(RevokeSession));
                assert_eq!(
                    guard.check(direct(), live(&key, 0.0, Mfa::Fido2), 1),
                    Err(RevokeSession)
                );
            }
        }
    }

    #[test]
    fn temporary_ineligibility_cannot_mask_critical_risk() {
        let key = binding();
        for (score, minimum) in [(100.0, RiskTier::Low), (0.0, RiskTier::Critical)] {
            let mut guard = guard();
            let event = Live {
                status: Ineligible,
                policy: Some(policy(minimum)),
                ..live(&key, score, Mfa::Passkey)
            };
            assert_eq!(guard.check(direct(), event, 1), Err(RevokeSession));
            assert_eq!(
                guard.check(direct(), live(&key, 0.0, Mfa::Passkey), 2),
                Err(RevokeSession)
            );
        }

        let mut guard = guard();
        let transient = Live {
            status: Ineligible,
            ..live(&key, 80.0, Mfa::Passkey)
        };
        assert_eq!(guard.check(direct(), transient, 1), Err(Forbidden));
        assert_eq!(guard.check(direct(), live(&key, 0.0, Mfa::None), 2), Ok(()));
    }

    #[test]
    fn independent_critical_evidence_only_sets_the_latch_on_bad_inputs() {
        let key = binding();
        for (score, policy) in [(100.0, None), (f64::NAN, Some(policy(RiskTier::Critical)))] {
            let mut guard = guard();
            let event = Live {
                policy,
                ..live(&key, score, Mfa::Passkey)
            };
            assert_eq!(guard.check(direct(), event, i64::MAX), Err(RevokeSession));
            assert_eq!(guard.last_now, 0);
            assert!(guard.held_floor == RiskTier::Low);
            assert_eq!(guard.observe(&key, ActiveDirectUser), Err(RevokeSession));
        }
    }

    #[test]
    fn score_and_policy_increases_survive_challenge_success_and_downgrade() {
        let key = binding();
        for (score, minimum) in [(60.0, RiskTier::Low), (0.0, RiskTier::High)] {
            let mut guard = guard();
            let event = Live {
                policy: Some(policy(minimum)),
                ..live(&key, score, Mfa::Totp)
            };
            assert_eq!(
                guard.check(direct(), event, 5),
                Err(PhishingResistantMfaRequired)
            );
            assert_eq!(
                guard.check(direct(), live(&key, 0.0, Mfa::Passkey), 4),
                Err(InvalidClock)
            );
            assert_eq!(
                guard.check(direct(), live(&key, 0.0, Mfa::Passkey), 5),
                Ok(())
            );
            assert_eq!(
                guard.check(direct(), live(&key, 0.0, Mfa::Totp), 6),
                Err(PhishingResistantMfaRequired)
            );
        }
    }

    #[test]
    fn invalid_inputs_cannot_move_the_floor_or_clock() {
        let mut guard = guard();
        let key = binding();
        assert_eq!(
            guard.check(direct(), live(&key, 30.0, Mfa::Totp), 2),
            Ok(())
        );
        for now in [-1, 1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.check(direct(), live(&key, 80.0, Mfa::Passkey), now),
                Err(InvalidClock)
            );
        }
        for invalid in [
            None,
            Some(Policy {
                tenant_id: 8,
                minimum_tier: RiskTier::Critical,
            }),
        ] {
            let event = Live {
                policy: invalid,
                ..live(&key, 80.0, Mfa::Passkey)
            };
            assert_eq!(guard.check(direct(), event, 10), Err(InvalidPolicy));
        }
        for score in [
            f64::NAN,
            f64::NEG_INFINITY,
            f64::INFINITY,
            -0.0,
            -f64::MIN_POSITIVE,
            100.0_f64.next_up(),
        ] {
            let event = Live {
                policy: Some(policy(RiskTier::High)),
                ..live(&key, score, Mfa::Passkey)
            };
            assert_eq!(guard.check(direct(), event, 10), Err(InvalidScore));
        }
        assert_eq!(
            guard.check(direct(), live(&key, 0.0, Mfa::None), 2),
            Err(MfaRequired)
        );
        assert_eq!(guard.check(direct(), live(&key, 0.0, Mfa::Totp), 2), Ok(()));
    }
}
