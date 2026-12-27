//! Serialize requests and lifecycle events through one guard per session
//! generation. The host verifies tokens and owns durable revocation. Require
//! fresh sign-in on state loss. Never recreate the guard on token refresh.
//! All times are trusted Unix seconds. Only a verified interactive ceremony
//! can restart the window. The absolute session lifetime still applies.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
pub use setjoin_authz::session_step_up_guard::SessionStatus;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};

pub const MAX_INTERVAL_SECS: i64 = crate::session_lifetime_cap_guard::MAX_ABSOLUTE_SECS;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799; // End of year 9999.

/// Resolve independently from the session authority on each use. Keep only
/// a constant-time comparable fingerprint of the decoded session identifier.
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

/// Single-use projection of the current sealed principal.
pub struct Actor {
    domain: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Actor {
    pub fn from_principal(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }

    fn require_direct_user(self, binding: &Binding) -> Result<(), Denial> {
        if self.domain != Some(binding.tenant_id)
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

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub interval_secs: i64,
}

impl Policy {
    fn interval(self, tenant_id: i64, ceiling: i64) -> Result<i64, Denial> {
        if self.tenant_id != tenant_id || !(1..=ceiling).contains(&self.interval_secs) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self.interval_secs)
    }
}

/// Fresh server evidence for this exact session. Report incomplete session
/// evidence as Ineligible and missing policy as None. Only confirmed device
/// management qualifies a persistent browser token.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: SessionStatus,
    pub policy: Option<Policy>,
    /// Latest verified re-authentication, or None if none has taken place.
    pub last_reauth: Option<i64>,
    pub persistent_browser: bool,
    pub managed_device: bool,
}

/// Fixed internal reasons only. Never log inputs or return them to clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    Revoked,
    Compromised,
    InvalidClock,
    InvalidPolicy,
    PersistentBrowserBlocked,
    ReauthRequired,
}

pub struct SigninFreqWindowGuard {
    binding: Binding,
    ceiling: i64,
    held_floor: i64,
    auth_time: i64,
    last_reauth: Option<i64>,
    last_now: i64,
    terminal: Option<Denial>,
}

impl SigninFreqWindowGuard {
    /// Initialize once from original sign-in evidence. Construction grants
    /// no access. Evaluate before issuing or accepting any browser token.
    pub fn new(
        binding: Binding,
        actor: Actor,
        policy: Policy,
        auth_time: i64,
        now: i64,
    ) -> Result<Self, Denial> {
        actor.require_direct_user(&binding)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || !(0..=now).contains(&auth_time) {
            return Err(Denial::InvalidClock);
        }
        let ceiling = policy.interval(binding.tenant_id, MAX_INTERVAL_SECS)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            auth_time,
            last_reauth: None,
            last_now: now,
            terminal: None,
        })
    }

    /// Deliver authoritative events even without a principal or a clock.
    /// The first matching terminal event permanently closes this generation.
    pub fn observe(&mut self, binding: &Binding, status: SessionStatus) -> Result<(), Denial> {
        if binding != &self.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            SessionStatus::Revoked => Denial::Revoked,
            SessionStatus::Compromised => Denial::Compromised,
            SessionStatus::Ineligible => return Err(Denial::Forbidden),
            SessionStatus::ActiveDirectUser => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Only Ok passes this check. Polling and renewal never slide the deadline.
    pub fn evaluate(&mut self, actor: Actor, live: Live<'_>, now: i64) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        actor.require_direct_user(&self.binding)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let interval = live
            .policy
            .ok_or(Denial::InvalidPolicy)?
            .interval(self.binding.tenant_id, self.ceiling)?;
        let anchor = live.last_reauth.unwrap_or(self.auth_time);
        if live.last_reauth < self.last_reauth || !(self.auth_time..=now).contains(&anchor) {
            return Err(Denial::InvalidClock);
        }
        let held_floor = self.held_floor.min(interval);
        let deadline = anchor.checked_add(held_floor).ok_or(Denial::InvalidClock)?;

        // Keep valid tightening and clock progress even on denial. Neither a
        // rollback nor a looser policy can revive an expired window.
        self.held_floor = held_floor;
        self.last_now = now;
        self.last_reauth = live.last_reauth;
        if live.persistent_browser && !live.managed_device {
            return Err(Denial::PersistentBrowserBlocked);
        }
        if now >= deadline {
            return Err(Denial::ReauthRequired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        interval_secs: 10,
    };

    fn actor() -> Actor {
        Actor {
            domain: Some(1),
            user_id: ActorId::new(2).unwrap(),
            generation: Generation(4),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn binding() -> Binding {
        Binding::new(1, actor().user_id, [3; 16], Generation(4)).unwrap()
    }

    fn guard() -> SigninFreqWindowGuard {
        SigninFreqWindowGuard::new(binding(), actor(), POLICY, 100, 100).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: SessionStatus::ActiveDirectUser,
            policy: Some(POLICY),
            last_reauth: None,
            persistent_browser: false,
            managed_device: false,
        }
    }

    fn interval(seconds: i64) -> Policy {
        Policy {
            interval_secs: seconds,
            ..POLICY
        }
    }

    #[test]
    fn invalid_bindings_and_non_direct_users_cannot_change_state() {
        let id = actor().user_id;
        for invalid in [
            Binding::new(0, id, [3; 16], Generation(4)),
            Binding::new(-1, id, [3; 16], Generation(4)),
            Binding::new(1, id, [0; 16], Generation(4)),
            Binding::new(1, id, [3; 16], Generation(0)),
        ] {
            assert!(matches!(invalid, Err(BindingMismatch)));
        }
        let mut guard = guard();
        let b = binding();
        let strict = Live {
            policy: Some(interval(1)),
            ..live(&b)
        };
        for denied in [
            Actor {
                domain: None,
                ..actor()
            },
            Actor {
                domain: Some(2),
                ..actor()
            },
            Actor {
                user_id: ActorId::new(3).unwrap(),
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
                guest: true,
                ..actor()
            },
            Actor {
                impersonated: true,
                ..actor()
            },
            Actor {
                agent: true,
                ..actor()
            },
        ] {
            assert_eq!(guard.evaluate(denied, strict, 109), Err(Forbidden));
        }
        assert_eq!(guard.evaluate(actor(), live(&b), 108), Ok(()));
        assert!(matches!(
            SigninFreqWindowGuard::new(
                binding(),
                Actor {
                    guest: true,
                    ..actor()
                },
                POLICY,
                0,
                0
            ),
            Err(Forbidden)
        ));
    }

    #[test]
    fn foreign_binding_can_neither_install_nor_read_a_latch() {
        let b = binding();
        for other in [
            Binding::new(2, b.user_id, [3; 16], Generation(4)),
            Binding::new(1, ActorId::new(3).unwrap(), [3; 16], Generation(4)),
            Binding::new(1, b.user_id, [5; 16], Generation(4)),
            Binding::new(1, b.user_id, [3; 16], Generation(5)),
        ] {
            let other = other.unwrap();
            let mut guard = guard();
            assert_eq!(
                guard.observe(&other, SessionStatus::Revoked),
                Err(BindingMismatch)
            );
            assert_eq!(
                guard.evaluate(actor(), live(&other), 100),
                Err(BindingMismatch)
            );
            assert_eq!(guard.evaluate(actor(), live(&b), 100), Ok(()));
            assert_eq!(
                guard.observe(&b, SessionStatus::Compromised),
                Err(Compromised)
            );
            assert_eq!(
                guard.observe(&other, SessionStatus::Revoked),
                Err(BindingMismatch)
            );
            assert_eq!(guard.evaluate(actor(), live(&b), 100), Err(Compromised));
        }
    }

    #[test]
    fn terminal_events_preempt_actor_time_policy_and_later_status() {
        let b = binding();
        for (status, reason) in [
            (SessionStatus::Revoked, Revoked),
            (SessionStatus::Compromised, Compromised),
        ] {
            for now in [-1, 99, 100, i64::MAX] {
                let mut guard = guard();
                let event = Live {
                    status,
                    policy: None,
                    last_reauth: Some(i64::MAX),
                    ..live(&b)
                };
                let guest = Actor {
                    guest: true,
                    ..actor()
                };
                assert_eq!(guard.evaluate(guest, event, now), Err(reason));
                assert_eq!(guard.observe(&b, SessionStatus::Ineligible), Err(reason));
                assert_eq!(guard.observe(&b, SessionStatus::Revoked), Err(reason));
                assert_eq!(guard.evaluate(actor(), live(&b), -1), Err(reason));
                assert_eq!(guard.evaluate(actor(), live(&b), 100), Err(reason));
            }
        }
    }

    #[test]
    fn only_an_authoritative_reauth_restarts_the_exclusive_window() {
        let b = binding();
        let mut guard = guard();
        for now in [100, 105, 109, 109] {
            assert_eq!(guard.evaluate(actor(), live(&b), now), Ok(()));
        }
        assert_eq!(guard.evaluate(actor(), live(&b), 110), Err(ReauthRequired));
        assert_eq!(guard.evaluate(actor(), live(&b), 109), Err(InvalidClock));
        let fresh = Live {
            last_reauth: Some(110),
            ..live(&b)
        };
        assert_eq!(guard.evaluate(actor(), fresh, 110), Ok(()));
        for last_reauth in [None, Some(109)] {
            let stale = Live {
                last_reauth,
                ..fresh
            };
            assert_eq!(guard.evaluate(actor(), stale, 119), Err(InvalidClock));
        }
        assert_eq!(guard.evaluate(actor(), fresh, 118), Ok(()));
        assert_eq!(guard.evaluate(actor(), fresh, 120), Err(ReauthRequired));
    }

    #[test]
    fn delayed_checks_use_auth_time_and_keep_the_shortest_valid_window() {
        let b = binding();
        let mut guard = SigninFreqWindowGuard::new(binding(), actor(), POLICY, 0, 3).unwrap();
        let strict = Live {
            policy: Some(interval(5)),
            ..live(&b)
        };
        assert_eq!(guard.evaluate(actor(), strict, 3), Ok(()));
        let invalid = Live {
            policy: Some(interval(11)),
            last_reauth: Some(8),
            ..live(&b)
        };
        assert_eq!(guard.evaluate(actor(), invalid, 8), Err(InvalidPolicy));
        assert_eq!(guard.evaluate(actor(), live(&b), 4), Ok(()));
        assert_eq!(guard.evaluate(actor(), live(&b), 5), Err(ReauthRequired));
    }

    #[test]
    fn tighter_interval_survives_expiry_reauth_and_policy_relaxation() {
        let b = binding();
        let mut guard = guard();
        let strict = Live {
            policy: Some(interval(4)),
            ..live(&b)
        };
        assert_eq!(guard.evaluate(actor(), strict, 104), Err(ReauthRequired));
        assert_eq!(guard.evaluate(actor(), live(&b), 105), Err(ReauthRequired));
        let fresh = Live {
            last_reauth: Some(105),
            ..live(&b)
        };
        assert_eq!(guard.evaluate(actor(), fresh, 108), Ok(()));
        assert_eq!(guard.evaluate(actor(), fresh, 109), Err(ReauthRequired));
    }

    #[test]
    fn management_is_required_for_persistence_on_every_use() {
        let b = binding();
        let mut guard = guard();
        let persistent = Live {
            persistent_browser: true,
            ..live(&b)
        };
        let managed = Live {
            managed_device: true,
            ..persistent
        };
        assert_eq!(guard.evaluate(actor(), managed, 100), Ok(()));
        let strict = Live {
            policy: Some(interval(3)),
            ..persistent
        };
        assert_eq!(
            guard.evaluate(actor(), strict, 101),
            Err(PersistentBrowserBlocked)
        );
        assert_eq!(guard.evaluate(actor(), live(&b), 102), Ok(()));
        assert_eq!(guard.evaluate(actor(), managed, 103), Err(ReauthRequired));
    }

    #[test]
    fn invalid_policy_cannot_tighten_or_advance_the_clock() {
        let b = binding();
        let mut guard = guard();
        for policy in [
            None,
            Some(Policy {
                tenant_id: 2,
                interval_secs: 1,
            }),
            Some(interval(-1)),
            Some(interval(0)),
            Some(interval(11)),
            Some(interval(i64::MAX)),
        ] {
            let invalid = Live { policy, ..live(&b) };
            assert_eq!(guard.evaluate(actor(), invalid, 109), Err(InvalidPolicy));
            assert_eq!((guard.held_floor, guard.last_now), (10, 100));
        }
        assert_eq!(guard.evaluate(actor(), live(&b), 108), Ok(()));
        for seconds in [0, -1, MAX_INTERVAL_SECS + 1, i64::MAX] {
            assert!(matches!(
                SigninFreqWindowGuard::new(binding(), actor(), interval(seconds), 0, 0),
                Err(InvalidPolicy)
            ));
        }
        assert!(
            SigninFreqWindowGuard::new(binding(), actor(), interval(MAX_INTERVAL_SECS), 0, 0)
                .is_ok()
        );
    }

    #[test]
    fn invalid_times_and_transient_ineligibility_leave_state_untouched() {
        for (auth_time, now) in [(-1, 0), (0, -1), (1, 0), (i64::MAX, i64::MAX)] {
            assert!(matches!(
                SigninFreqWindowGuard::new(binding(), actor(), POLICY, auth_time, now),
                Err(InvalidClock)
            ));
        }
        let b = binding();
        let mut guard = guard();
        let strict = Live {
            policy: Some(interval(1)),
            ..live(&b)
        };
        for now in [-1, 99, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(guard.evaluate(actor(), strict, now), Err(InvalidClock));
        }
        for last_reauth in [-1, 99, 110, i64::MAX] {
            let invalid = Live {
                last_reauth: Some(last_reauth),
                ..strict
            };
            assert_eq!(guard.evaluate(actor(), invalid, 109), Err(InvalidClock));
        }
        let ineligible = Live {
            status: SessionStatus::Ineligible,
            ..strict
        };
        assert_eq!(guard.evaluate(actor(), ineligible, 109), Err(Forbidden));
        assert_eq!(guard.evaluate(actor(), live(&b), 108), Ok(()));
    }
}
