//! Keep one guard per authenticated guest session generation. Serialize access,
//! refreshes and lifecycle events through it. After expiry or state loss require
//! fresh authentication and a new binding. The host owns durable revocation,
//! event delivery to every affected session and resource authorization.
//! Use trusted Unix seconds and committed evidence independent of the request.
#![forbid(unsafe_code)]

use super::guest_session_scope_guard::GuestStatus;
use setjoin_authz::principals::UserPrincipal;
pub use setjoin_authz::session_idle_cap_guard::{Activity, Policy, SessionStatus};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::fmt;

pub const MAX_IDLE_SECS: i64 = 3_600;
pub const MAX_ABSOLUTE_SECS: i64 = 12 * 3_600;
const MAX_UTC_SECS: i64 = 253_402_300_799;

/// Internal reasons only. Return a uniform refusal to callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Ineligible,
    InvalidPolicy,
    InvalidClock,
    DomainBlocked,
    SponsorRevoked,
    Revoked,
    Expired,
}

/// Resolve from the authenticated session on every use. Only the fingerprint
/// of the decoded session identifier is retained and compared in constant time.
#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    guest_id: ActorId,
    session_id: CtOutput<Sha256>,
    generation: Generation,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        guest_id: ActorId,
        session_id: [u8; 16],
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) || i64::try_from(generation.0).is_err() {
            return Err(Denial::InvalidBinding);
        }
        let session_id = CtOutput::new(Sha256::digest(session_id));
        if session_id == CtOutput::<Sha256>::new(Sha256::digest([0; 16]))
            || session_id == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            guest_id,
            session_id,
            generation,
        })
    }
}

/// Supply fresh status for this exact binding. Map quarantine or incomplete
/// sponsor/domain evidence to Ineligible, preserving any known terminal facts.
/// Lifecycle notifications need no policy.
#[derive(Clone, Copy)]
pub struct LiveSession<'a> {
    pub binding: &'a Binding,
    pub guest: GuestStatus,
    pub session: SessionStatus,
    pub domain_blocked: bool,
    pub sponsor_revoked: bool,
    pub policy: Option<Policy>,
}

impl LiveSession<'_> {
    fn policy(self) -> Result<Policy, Denial> {
        let policy = self.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.tenant_id != self.binding.tenant_id {
            return Err(Denial::WrongBinding);
        }
        if !(1..=MAX_IDLE_SECS).contains(&policy.idle_secs)
            || !(1..=MAX_ABSOLUTE_SECS).contains(&policy.absolute_secs)
            || policy.idle_secs > policy.absolute_secs
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(policy)
    }
}

// Private projection of a freshly verified principal. Never retain audit data.
#[derive(Clone, Copy)]
struct Actor {
    tenant_id: Option<i64>,
    id: ActorId,
    generation: Generation,
    direct_guest: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            tenant_id: user.domain_id(),
            id: user.user(),
            generation: user.generation(),
            direct_guest: user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: &Binding) -> Result<(), Denial> {
        if !self.direct_guest
            || self.tenant_id != Some(binding.tenant_id)
            || self.id != binding.guest_id
            || self.generation != binding.generation
        {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }
}

#[derive(Default)]
struct Fences {
    domain_blocked: bool,
    sponsor_revoked: bool,
    revoked: bool,
    expired: bool,
}

impl Fences {
    fn observe(&mut self, live: LiveSession<'_>) -> Result<(), Denial> {
        self.domain_blocked |= live.domain_blocked;
        self.sponsor_revoked |= live.sponsor_revoked;
        self.revoked |= matches!(live.session, SessionStatus::Revoked)
            || matches!(live.guest, GuestStatus::Disabled | GuestStatus::Revoked);
        self.expired |=
            matches!(live.session, SessionStatus::Expired) || live.guest == GuestStatus::Expired;

        if self.domain_blocked {
            Err(Denial::DomainBlocked)
        } else if self.sponsor_revoked {
            Err(Denial::SponsorRevoked)
        } else if self.revoked {
            Err(Denial::Revoked)
        } else if self.expired {
            Err(Denial::Expired)
        } else if live.guest != GuestStatus::Active
            || !matches!(live.session, SessionStatus::Active)
        {
            Err(Denial::Ineligible)
        } else {
            Ok(())
        }
    }
}

pub struct GuestSessionIdleCapGuard {
    binding: Binding,
    fences: Fences,
    policy: Policy,
    issued_at: i64,
    last_activity: i64,
    last_now: i64,
}

impl fmt::Debug for GuestSessionIdleCapGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestSessionIdleCapGuard")
            .finish_non_exhaustive()
    }
}

fn deadline(start: i64, ttl: i64) -> Result<i64, Denial> {
    start.checked_add(ttl).ok_or(Denial::InvalidClock)
}

impl GuestSessionIdleCapGuard {
    /// Call only at initial sign-in. A refresh must use the existing guard.
    pub fn issue(user: &UserPrincipal, live: LiveSession<'_>, now: i64) -> Result<Self, Denial> {
        Self::issue_for(live, now, || user.into())
    }

    fn issue_for(
        live: LiveSession<'_>,
        now: i64,
        actor: impl FnOnce() -> Actor,
    ) -> Result<Self, Denial> {
        let mut fences = Fences::default();
        fences.observe(live)?;
        actor().require_direct_user(live.binding)?;
        let policy = live.policy()?;
        if now < 0 || deadline(now, policy.absolute_secs)? > MAX_UTC_SECS {
            return Err(Denial::InvalidClock);
        }
        Ok(Self {
            binding: live.binding.clone(),
            fences,
            policy,
            issued_at: now,
            last_activity: now,
            last_now: now,
        })
    }

    /// Deliver committed events even without a principal or clock. A matching
    /// terminal event is retained even though observation returns a denial.
    pub fn observe(&mut self, live: LiveSession<'_>) -> Result<(), Denial> {
        if live.binding != &self.binding {
            return Err(Denial::WrongBinding);
        }
        self.fences.observe(live)
    }

    /// Recheck on every dispatch. Only verified interaction resets inactivity.
    /// Background checks and token refreshes must use Passive.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        live: LiveSession<'_>,
        activity: Activity,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, activity, now, || user.into())
    }

    fn evaluate(
        &mut self,
        live: LiveSession<'_>,
        activity: Activity,
        now: i64,
        actor: impl FnOnce() -> Actor,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        actor().require_direct_user(&self.binding)?;
        let policy = live.policy()?;
        if policy.idle_secs > self.policy.idle_secs
            || policy.absolute_secs > self.policy.absolute_secs
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UTC_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }

        // Apply both exclusive limits to their old anchors before accepting
        // activity. Polling can advance the clock but cannot buy more time.
        let idle = deadline(self.last_activity, policy.idle_secs)?;
        let absolute = deadline(self.issued_at, policy.absolute_secs)?;
        if now >= idle || now >= absolute {
            self.fences.expired = true;
            return Err(Denial::Expired);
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
    use Activity::{Interactive, Passive};
    use Denial::*;

    const GEN: Generation = Generation(4);
    const POLICY: Policy = Policy {
        tenant_id: 7,
        idle_secs: 10,
        absolute_secs: 25,
    };

    fn id(value: i64) -> ActorId {
        ActorId::new(value).unwrap()
    }

    fn binding() -> Binding {
        Binding::new(7, id(2), [3; 16], GEN).unwrap()
    }

    fn actor() -> Actor {
        Actor {
            tenant_id: Some(7),
            id: id(2),
            generation: GEN,
            direct_guest: true,
        }
    }

    fn no_actor() -> Actor {
        panic!("unexpected principal access")
    }

    fn active(binding: &Binding) -> LiveSession<'_> {
        LiveSession {
            binding,
            guest: GuestStatus::Active,
            session: SessionStatus::Active,
            domain_blocked: false,
            sponsor_revoked: false,
            policy: Some(POLICY),
        }
    }

    fn issue() -> GuestSessionIdleCapGuard {
        GuestSessionIdleCapGuard::issue_for(active(&binding()), 100, actor).unwrap()
    }

    #[test]
    fn invalid_bindings_cannot_be_constructed() {
        for result in [
            Binding::new(0, id(2), [3; 16], GEN),
            Binding::new(-1, id(2), [3; 16], GEN),
            Binding::new(7, id(2), [0; 16], GEN),
            Binding::new(7, id(2), [3; 16], Generation(0)),
            Binding::new(7, id(2), [3; 16], Generation(u64::MAX)),
        ] {
            assert!(matches!(result, Err(InvalidBinding)));
        }
    }

    #[test]
    fn foreign_evidence_can_neither_set_nor_read_fences() {
        let others = [
            Binding::new(8, id(2), [3; 16], GEN),
            Binding::new(7, id(3), [3; 16], GEN),
            Binding::new(7, id(2), [4; 16], GEN),
            Binding::new(7, id(2), [3; 16], Generation(5)),
        ]
        .map(Result::unwrap);
        let mut guard = issue();
        let key = binding();
        let live = active(&key);
        for other in &others {
            let foreign = LiveSession {
                domain_blocked: true,
                policy: None,
                ..active(other)
            };
            assert_eq!(guard.observe(foreign), Err(WrongBinding));
            assert_eq!(
                guard.evaluate(foreign, Interactive, -1, no_actor),
                Err(WrongBinding)
            );
        }
        assert_eq!(guard.evaluate(live, Passive, 100, actor), Ok(()));
        assert_eq!(
            guard.observe(LiveSession {
                sponsor_revoked: true,
                ..live
            }),
            Err(SponsorRevoked)
        );
        for other in &others {
            assert_eq!(guard.observe(active(other)), Err(WrongBinding));
        }
        assert_eq!(guard.observe(live), Err(SponsorRevoked));
    }

    #[test]
    fn terminal_evidence_precedes_actor_policy_clock_and_transient_status() {
        let key = binding();
        let live = active(&key);
        for (domain_blocked, sponsor_revoked, session, reason) in [
            (true, true, SessionStatus::Revoked, DomainBlocked),
            (true, false, SessionStatus::Ineligible, DomainBlocked),
            (false, true, SessionStatus::Revoked, SponsorRevoked),
            (false, true, SessionStatus::Ineligible, SponsorRevoked),
            (false, false, SessionStatus::Revoked, Revoked),
            (false, false, SessionStatus::Expired, Expired),
        ] {
            let event = LiveSession {
                guest: GuestStatus::Invited,
                session,
                sponsor_revoked,
                domain_blocked,
                policy: None,
                ..live
            };
            assert_eq!(
                GuestSessionIdleCapGuard::issue_for(event, -1, no_actor).unwrap_err(),
                reason
            );
            let mut guard = issue();
            assert_eq!(
                guard.evaluate(event, Interactive, -1, no_actor),
                Err(reason)
            );
            assert_eq!(guard.observe(event), Err(reason));
            assert_eq!(
                guard.evaluate(live, Passive, i64::MAX, no_actor),
                Err(reason)
            );
            assert_eq!(guard.evaluate(live, Interactive, 100, actor), Err(reason));
        }
    }

    #[test]
    fn priority_survives_later_events_and_active_replay() {
        let key = binding();
        let live = active(&key);
        for (guest, reason) in [
            (GuestStatus::Disabled, Revoked),
            (GuestStatus::Revoked, Revoked),
            (GuestStatus::Expired, Expired),
        ] {
            let mut guard = issue();
            let event = LiveSession {
                guest,
                policy: None,
                ..live
            };
            assert_eq!(guard.observe(event), Err(reason));
            assert_eq!(guard.observe(live), Err(reason));
            assert_eq!(
                guard.observe(LiveSession {
                    sponsor_revoked: true,
                    ..event
                }),
                Err(SponsorRevoked)
            );
            assert_eq!(
                guard.observe(LiveSession {
                    domain_blocked: true,
                    ..event
                }),
                Err(DomainBlocked)
            );
            assert_eq!(guard.observe(event), Err(DomainBlocked));
        }
    }

    #[test]
    fn only_current_direct_guest_can_issue_or_refresh() {
        let key = binding();
        let live = active(&key);
        let mut guard = issue();
        for invalid in [
            Actor {
                tenant_id: None,
                ..actor()
            },
            Actor {
                tenant_id: Some(8),
                ..actor()
            },
            Actor {
                id: id(3),
                ..actor()
            },
            Actor {
                generation: Generation(0),
                ..actor()
            },
            Actor {
                generation: Generation(5),
                ..actor()
            },
            Actor {
                direct_guest: false,
                ..actor()
            },
        ] {
            assert_eq!(
                GuestSessionIdleCapGuard::issue_for(live, 100, || invalid).unwrap_err(),
                Ineligible
            );
            assert_eq!(
                guard.evaluate(live, Interactive, 109, || invalid),
                Err(Ineligible)
            );
        }
        for unavailable in [
            LiveSession {
                guest: GuestStatus::Invited,
                ..live
            },
            LiveSession {
                session: SessionStatus::Ineligible,
                ..live
            },
        ] {
            assert_eq!(
                guard.evaluate(unavailable, Interactive, 109, no_actor),
                Err(Ineligible)
            );
        }
        assert_eq!(guard.evaluate(live, Passive, 100, actor), Ok(()));
        assert_eq!(guard.evaluate(live, Interactive, 110, actor), Err(Expired));
    }

    #[test]
    fn passive_traffic_advances_only_the_clock_and_expiry_cannot_be_reversed() {
        let key = binding();
        let live = active(&key);
        let mut guard = issue();
        assert_eq!(guard.evaluate(live, Interactive, 104, actor), Ok(()));
        assert_eq!(
            guard.evaluate(live, Interactive, 103, actor),
            Err(InvalidClock)
        );
        assert_eq!(guard.evaluate(live, Passive, 113, actor), Ok(()));
        assert_eq!(
            guard.evaluate(live, Interactive, 112, actor),
            Err(InvalidClock)
        );
        assert_eq!(guard.evaluate(live, Interactive, 114, actor), Err(Expired));
        assert_eq!(
            guard.evaluate(live, Interactive, 113, no_actor),
            Err(Expired)
        );
    }

    #[test]
    fn interactive_traffic_cannot_extend_the_absolute_lifetime() {
        let key = binding();
        let live = active(&key);
        let mut guard = issue();
        for now in [109, 118, 124] {
            assert_eq!(guard.evaluate(live, Interactive, now, actor), Ok(()));
        }
        assert_eq!(guard.evaluate(live, Interactive, 125, actor), Err(Expired));
        assert_eq!(guard.evaluate(live, Passive, -1, no_actor), Err(Expired));
    }

    #[test]
    fn guest_ceilings_are_inclusive_and_invalid_limits_are_never_clamped() {
        let key = binding();
        let max = Policy {
            idle_secs: MAX_IDLE_SECS,
            absolute_secs: MAX_ABSOLUTE_SECS,
            ..POLICY
        };
        let live = LiveSession {
            policy: Some(max),
            ..active(&key)
        };
        let mut guard = GuestSessionIdleCapGuard::issue_for(live, 0, actor).unwrap();
        for (idle_secs, absolute_secs) in [
            (0, 1),
            (-1, 10),
            (1, 0),
            (1, -1),
            (2, 1),
            (MAX_IDLE_SECS + 1, MAX_ABSOLUTE_SECS),
            (1, MAX_ABSOLUTE_SECS + 1),
            (1, i64::MAX),
        ] {
            let invalid = LiveSession {
                policy: Some(Policy {
                    idle_secs,
                    absolute_secs,
                    ..POLICY
                }),
                ..live
            };
            assert_eq!(
                GuestSessionIdleCapGuard::issue_for(invalid, 0, actor).unwrap_err(),
                InvalidPolicy
            );
            assert_eq!(
                guard.evaluate(invalid, Interactive, 99, actor),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(guard.evaluate(live, Passive, 0, actor), Ok(()));
        assert_eq!(
            guard.evaluate(live, Interactive, 3_600, actor),
            Err(Expired)
        );
        let mut guard = GuestSessionIdleCapGuard::issue_for(live, 0, actor).unwrap();
        for now in (0..43_200).step_by(3_000) {
            assert_eq!(guard.evaluate(live, Interactive, now, actor), Ok(()));
        }
        assert_eq!(
            guard.evaluate(live, Interactive, 43_200, actor),
            Err(Expired)
        );
    }

    #[test]
    fn tightening_uses_original_anchors_and_refuses_partial_relaxation() {
        let key = binding();
        let live = active(&key);
        let strict = LiveSession {
            policy: Some(Policy {
                idle_secs: 6,
                absolute_secs: 12,
                ..POLICY
            }),
            ..live
        };
        let mut guard = issue();
        assert_eq!(
            guard.evaluate(strict, Interactive, 106, actor),
            Err(Expired)
        );
        assert_eq!(guard.evaluate(live, Passive, 100, actor), Err(Expired));

        let mut guard = issue();
        assert_eq!(guard.evaluate(live, Interactive, 109, actor), Ok(()));
        assert_eq!(guard.evaluate(strict, Passive, 110, actor), Ok(()));
        for (idle_secs, absolute_secs) in [(7, 11), (1, 13)] {
            let relaxed = LiveSession {
                policy: Some(Policy {
                    idle_secs,
                    absolute_secs,
                    ..POLICY
                }),
                ..live
            };
            assert_eq!(
                guard.evaluate(relaxed, Interactive, 120, actor),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(guard.evaluate(strict, Interactive, 111, actor), Ok(()));
        assert_eq!(
            guard.evaluate(strict, Interactive, 112, actor),
            Err(Expired)
        );
    }

    #[test]
    fn bad_evidence_and_unrepresentable_clocks_leave_no_trace() {
        let key = binding();
        let live = active(&key);
        let mut guard = issue();
        for now in [i64::MIN, -1, MAX_UTC_SECS + 1, i64::MAX - 1, i64::MAX] {
            assert_eq!(
                GuestSessionIdleCapGuard::issue_for(live, now, actor).unwrap_err(),
                InvalidClock
            );
            let tighter = LiveSession {
                policy: Some(Policy {
                    idle_secs: 1,
                    ..POLICY
                }),
                ..live
            };
            assert_eq!(
                guard.evaluate(tighter, Interactive, now, actor),
                Err(InvalidClock)
            );
        }
        let foreign = Policy {
            tenant_id: 8,
            ..POLICY
        };
        for (policy, reason) in [(None, InvalidPolicy), (Some(foreign), WrongBinding)] {
            let invalid = LiveSession { policy, ..live };
            assert_eq!(
                GuestSessionIdleCapGuard::issue_for(invalid, 100, actor).unwrap_err(),
                reason
            );
            assert_eq!(
                guard.evaluate(invalid, Interactive, 109, actor),
                Err(reason)
            );
        }
        assert_eq!(guard.evaluate(live, Passive, 100, actor), Ok(()));
        assert_eq!(guard.evaluate(live, Passive, 109, actor), Ok(()));
        assert_eq!(guard.evaluate(live, Interactive, 110, actor), Err(Expired));
    }

    #[test]
    fn diagnostics_are_opaque() {
        let mut guard = issue();
        let key = binding();
        let event = LiveSession {
            sponsor_revoked: true,
            ..active(&key)
        };
        let denial = guard.observe(event).unwrap_err();
        assert_eq!(
            format!("{guard:?} {denial:?}"),
            "GuestSessionIdleCapGuard { .. } SponsorRevoked"
        );
    }
}
