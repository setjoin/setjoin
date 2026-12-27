//! Serialize checks and events through one guard per server-issued session
//! generation. Resolve the binding from the authenticated session on each use.
//! Keep it stable across token refreshes. The host must persist the clocks,
//! policy and terminal state or require a fresh sign-in after state loss.
//! Times are trusted Unix seconds. Route permissions remain separate.
#![forbid(unsafe_code)]

use crate::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use subtle::ConstantTimeEq;

// Match the conditional-access session lifetime ceilings.
pub const MAX_IDLE_SECS: i64 = 86_400;
pub const MAX_ABSOLUTE_SECS: i64 = 30 * 86_400;

/// Internal reasons only. Return a uniform denial on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Ineligible,
    InvalidPolicy,
    InvalidClock,
    Revoked,
    Expired,
}

/// The session authority supplies the decoded identifier. Only its
/// constant-time comparable fingerprint survives construction.
#[derive(Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    session_id: CtOutput<Sha256>,
    generation: Generation,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        session_id: [u8; 16],
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) || bool::from(session_id.ct_eq(&[0; 16])) {
            return Err(Denial::InvalidBinding);
        }
        let session_id = CtOutput::<Sha256>::new(Sha256::digest(session_id));
        if session_id == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            session_id,
            generation,
        })
    }

    fn require_direct_user(&self, user: &UserPrincipal) -> Result<(), Denial> {
        if user.domain_id() != Some(self.tenant_id)
            || user.user() != self.user_id
            || user.generation() != self.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }
}

/// Both limits are mandatory. A generation can tighten either limit, but
/// relaxing one requires fresh authentication and a new generation.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub idle_secs: i64,
    pub absolute_secs: i64,
}

impl Policy {
    fn validate(self, binding: &Binding) -> Result<(), Denial> {
        if self.tenant_id != binding.tenant_id {
            return Err(Denial::WrongBinding);
        }
        if !(1..=MAX_IDLE_SECS).contains(&self.idle_secs)
            || !(1..=MAX_ABSOLUTE_SECS).contains(&self.absolute_secs)
            || self.idle_secs > self.absolute_secs
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// From the session authority. Map unavailable evidence to Ineligible.
#[derive(Clone, Copy)]
pub enum SessionStatus {
    Active,
    Ineligible,
    Revoked,
    Expired,
}

#[derive(Clone, Copy)]
pub enum Activity {
    /// Background checks and refreshes never reset inactivity.
    Passive,
    /// Only for verified user interaction.
    Interactive,
}

pub struct SessionIdleCapGuard {
    binding: Binding,
    policy: Policy,
    issued_at: i64,
    last_activity: i64,
    last_now: i64,
    terminal: Option<Denial>,
}

fn deadline(start: i64, ttl: i64) -> Result<i64, Denial> {
    start.checked_add(ttl).ok_or(Denial::InvalidClock)
}

impl SessionIdleCapGuard {
    /// Call once at session issuance following successful authentication.
    pub fn issue(
        binding: Binding,
        user: &UserPrincipal,
        policy: Policy,
        now: i64,
    ) -> Result<Self, Denial> {
        binding.require_direct_user(user)?;
        policy.validate(&binding)?;
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        deadline(now, policy.absolute_secs)?;
        Ok(Self {
            binding,
            policy,
            issued_at: now,
            last_activity: now,
            last_now: now,
            terminal: None,
        })
    }

    /// Apply a trusted status even without a principal, policy or usable
    /// clock. An error can permanently close this generation.
    pub fn observe(&mut self, live: &Binding, status: SessionStatus) -> Result<(), Denial> {
        if live != &self.binding {
            return Err(Denial::WrongBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            SessionStatus::Active => return Ok(()),
            SessionStatus::Ineligible => return Err(Denial::Ineligible),
            SessionStatus::Revoked => Denial::Revoked,
            SessionStatus::Expired => Denial::Expired,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Both deadlines are exclusive. Apply tighter limits to the original
    /// anchors before counting any activity from this request.
    pub fn check(
        &mut self,
        live: &Binding,
        status: SessionStatus,
        user: &UserPrincipal,
        policy: Policy,
        activity: Activity,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live, status)?;
        live.require_direct_user(user)?;
        policy.validate(live)?;
        if policy.idle_secs > self.policy.idle_secs
            || policy.absolute_secs > self.policy.absolute_secs
        {
            return Err(Denial::InvalidPolicy);
        }
        // last_now starts nonnegative. Reject an unrepresentable clock
        // horizon before it can advance the watermark or force expiry.
        if now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        deadline(now, policy.absolute_secs)?;
        let idle = deadline(self.last_activity, policy.idle_secs)?;
        let absolute = deadline(self.issued_at, policy.absolute_secs)?;
        if now >= idle || now >= absolute {
            return self.observe(live, SessionStatus::Expired);
        }
        self.policy = policy;
        self.last_now = now;
        if matches!(activity, Activity::Interactive) {
            self.last_activity = now;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use Activity::{Interactive, Passive};
    use Denial::*;
    use SessionStatus::Active;

    const GEN: Generation = Generation(4);
    const POLICY: Policy = Policy {
        tenant_id: 7,
        idle_secs: 10,
        absolute_secs: 25,
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding::new(7, actor(2), [3; 16], GEN).unwrap()
    }

    fn principal(
        id: i64,
        tenant: Option<i64>,
        generation: Generation,
        guest: bool,
        impersonator: Option<ActorId>,
    ) -> UserPrincipal {
        UserPrincipal::new(
            actor(id),
            guest,
            tenant,
            Default::default(),
            Default::default(),
            generation,
            impersonator,
            AuditMeta::new("", ""),
        )
    }

    fn user() -> UserPrincipal {
        principal(2, Some(7), GEN, false, None)
    }

    fn issue() -> SessionIdleCapGuard {
        SessionIdleCapGuard::issue(binding(), &user(), POLICY, 100).unwrap()
    }

    fn check(guard: &mut SessionIdleCapGuard, activity: Activity, now: i64) -> Result<(), Denial> {
        guard.check(&binding(), Active, &user(), POLICY, activity, now)
    }

    #[test]
    fn incomplete_bindings_are_refused() {
        for invalid in [
            Binding::new(0, actor(2), [3; 16], GEN),
            Binding::new(-1, actor(2), [3; 16], GEN),
            Binding::new(7, actor(2), [0; 16], GEN),
            Binding::new(7, actor(2), [3; 16], Generation(0)),
        ] {
            assert!(matches!(invalid, Err(InvalidBinding)));
        }
    }

    #[test]
    fn only_the_exact_binding_can_install_or_read_a_latch() {
        let mut guard = issue();
        let others = [
            Binding::new(8, actor(2), [3; 16], GEN),
            Binding::new(7, actor(3), [3; 16], GEN),
            Binding::new(7, actor(2), [4; 16], GEN),
            Binding::new(7, actor(2), [3; 16], Generation(5)),
        ]
        .map(Result::unwrap);
        for other in &others {
            for status in [Active, SessionStatus::Revoked, SessionStatus::Expired] {
                assert_eq!(guard.observe(other, status), Err(WrongBinding));
            }
        }
        assert_eq!(check(&mut guard, Passive, 100), Ok(()));
        assert_eq!(
            guard.observe(&binding(), SessionStatus::Revoked),
            Err(Revoked)
        );
        for other in &others {
            assert_eq!(
                guard.observe(other, SessionStatus::Expired),
                Err(WrongBinding)
            );
        }
        assert_eq!(check(&mut guard, Interactive, 101), Err(Revoked));
    }

    #[test]
    fn first_terminal_event_wins_even_with_bad_proof_policy_and_clock() {
        let invalid = user().with_agent_grant_id(Some(String::new()));
        let bad_policy = Policy {
            idle_secs: 0,
            ..POLICY
        };
        for (status, reason) in [
            (SessionStatus::Revoked, Revoked),
            (SessionStatus::Expired, Expired),
        ] {
            let mut guard = issue();
            assert_eq!(
                guard.check(&binding(), status, &invalid, bad_policy, Interactive, -1),
                Err(reason)
            );
            for later in [
                SessionStatus::Ineligible,
                SessionStatus::Expired,
                SessionStatus::Revoked,
                Active,
            ] {
                assert_eq!(guard.observe(&binding(), later), Err(reason));
            }
            assert_eq!(check(&mut guard, Interactive, i64::MAX), Err(reason));
            assert_eq!(check(&mut guard, Passive, 100), Err(reason));
        }
    }

    #[test]
    fn issuance_and_activity_require_the_same_sealed_direct_user() {
        let mut guard = issue();
        for invalid in [
            principal(2, None, GEN, false, None),
            principal(2, Some(8), GEN, false, None),
            principal(3, Some(7), GEN, false, None),
            principal(2, Some(7), Generation(0), false, None),
            principal(2, Some(7), Generation(3), false, None),
            principal(2, Some(7), GEN, true, None),
            principal(2, Some(7), GEN, false, Some(actor(3))),
            user().with_agent_grant_id(Some(String::new())),
        ] {
            assert!(matches!(
                SessionIdleCapGuard::issue(binding(), &invalid, POLICY, 100),
                Err(Ineligible)
            ));
            assert_eq!(
                guard.check(&binding(), Active, &invalid, POLICY, Interactive, 109),
                Err(Ineligible)
            );
        }
        assert_eq!(
            guard.observe(&binding(), SessionStatus::Ineligible),
            Err(Ineligible)
        );
        let foreign = Policy {
            tenant_id: 8,
            ..POLICY
        };
        assert_eq!(
            guard.check(&binding(), Active, &user(), foreign, Interactive, 109),
            Err(WrongBinding)
        );
        assert_eq!(check(&mut guard, Passive, 100), Ok(()));
        assert_eq!(check(&mut guard, Interactive, 110), Err(Expired));
    }

    #[test]
    fn passive_checks_advance_only_the_clock_and_idle_expiry_is_permanent() {
        let mut guard = issue();
        for now in [100, 109, 109] {
            assert_eq!(check(&mut guard, Passive, now), Ok(()));
        }
        assert_eq!(check(&mut guard, Interactive, 108), Err(InvalidClock));
        assert_eq!(check(&mut guard, Interactive, 110), Err(Expired));
        assert_eq!(
            guard.observe(&binding(), SessionStatus::Revoked),
            Err(Expired)
        );
        assert_eq!(check(&mut guard, Interactive, 109), Err(Expired));
    }

    #[test]
    fn activity_slides_idle_but_never_the_absolute_deadline() {
        let mut guard = issue();
        for now in [109, 118, 124] {
            assert_eq!(check(&mut guard, Interactive, now), Ok(()));
        }
        assert_eq!(check(&mut guard, Interactive, 125), Err(Expired));
        assert_eq!(check(&mut guard, Passive, -1), Err(Expired));
    }

    #[test]
    fn policy_tightening_uses_original_anchors_and_cannot_be_undone() {
        let mut guard = issue();
        let strict = Policy {
            idle_secs: 6,
            absolute_secs: 12,
            ..POLICY
        };
        assert_eq!(check(&mut guard, Interactive, 109), Ok(()));
        assert_eq!(
            guard.check(&binding(), Active, &user(), strict, Passive, 110),
            Ok(())
        );
        assert_eq!(check(&mut guard, Interactive, 120), Err(InvalidPolicy));
        assert_eq!(
            guard.check(&binding(), Active, &user(), strict, Interactive, 112),
            Err(Expired)
        );
        let mut guard = issue();
        assert_eq!(
            guard.check(&binding(), Active, &user(), strict, Interactive, 106),
            Err(Expired)
        );
        assert_eq!(check(&mut guard, Passive, 100), Err(Expired));
    }

    #[test]
    fn raising_either_limit_rejects_the_entire_update() {
        for (idle_secs, absolute_secs) in [(11, 12), (1, 26)] {
            let mut guard = issue();
            let policy = Policy {
                idle_secs,
                absolute_secs,
                ..POLICY
            };
            assert_eq!(
                guard.check(&binding(), Active, &user(), policy, Interactive, 109),
                Err(InvalidPolicy)
            );
            assert_eq!(check(&mut guard, Passive, 101), Ok(()));
            assert_eq!(check(&mut guard, Passive, 110), Err(Expired));
        }
    }

    #[test]
    fn invalid_limits_are_rejected_without_changing_policy_or_clocks() {
        let max = Policy {
            idle_secs: MAX_IDLE_SECS,
            absolute_secs: MAX_ABSOLUTE_SECS,
            ..POLICY
        };
        let mut guard = SessionIdleCapGuard::issue(binding(), &user(), max, 0).unwrap();
        for (idle_secs, absolute_secs) in [
            (i64::MIN, 1),
            (0, 1),
            (MAX_IDLE_SECS + 1, MAX_ABSOLUTE_SECS),
            (1, -1),
            (1, 0),
            (1, MAX_ABSOLUTE_SECS + 1),
            (1, i64::MAX),
            (2, 1),
        ] {
            let policy = Policy {
                idle_secs,
                absolute_secs,
                ..POLICY
            };
            assert!(matches!(
                SessionIdleCapGuard::issue(binding(), &user(), policy, 0),
                Err(InvalidPolicy)
            ));
            assert_eq!(
                guard.check(&binding(), Active, &user(), policy, Interactive, 99),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            guard.check(&binding(), Active, &user(), max, Passive, 0),
            Ok(())
        );
        assert_eq!(
            guard.check(&binding(), Active, &user(), max, Interactive, MAX_IDLE_SECS),
            Err(Expired)
        );
    }

    #[test]
    fn invalid_clocks_and_overflow_never_expire_or_poison_the_session() {
        for now in [-1, i64::MIN, i64::MAX - 24, i64::MAX] {
            assert!(matches!(
                SessionIdleCapGuard::issue(binding(), &user(), POLICY, now),
                Err(InvalidClock)
            ));
        }
        let mut guard = issue();
        for now in [i64::MIN, -1, 99, i64::MAX - 24, i64::MAX] {
            assert_eq!(check(&mut guard, Interactive, now), Err(InvalidClock));
        }
        assert_eq!(check(&mut guard, Passive, 100), Ok(()));
        assert_eq!(check(&mut guard, Passive, 110), Err(Expired));
    }
}
