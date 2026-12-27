//! Serialize checks and lifecycle events through one guard per verified device
//! binding. The host must preserve its history across retries and restarts.
//! If history is lost, require a new enrollment generation before granting grace.
//! Only use authoritative device evidence and trusted Unix seconds.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};

pub const MAX_GRACE_SECS: i64 = 7 * 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799; // End of year 9999.

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    device_id: i64,
    user_id: ActorId,
    generation: Generation,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        device_id: i64,
        user_id: ActorId,
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || device_id <= 0 || generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            device_id,
            user_id,
            generation,
        })
    }
}

/// Fresh projection of the sealed principal for a single check.
pub struct Actor {
    tenant_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Actor {
    pub fn from_principal(user: &UserPrincipal) -> Self {
        Self {
            tenant_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }

    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.guest
            || self.impersonated
            || self.agent
            || self.tenant_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Resolve independently of the request. Include pending and completed wipes.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub wipe_fenced: bool,
    pub retired: bool,
    pub revoked: bool,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    /// Zero blocks non-compliant devices immediately.
    pub grace_secs: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Compliance {
    Compliant,
    NonCompliant,
    /// Missing or inconclusive evidence cannot establish compliance or start grace.
    TransientCheckError,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    Compliant,
    Grace,
}

/// Fixed internal codes only. Return a uniform denial to the peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    TransientCheckError,
    Blocked,
    WipeFenced,
    Retired,
    Revoked,
}

struct Window {
    first_non_compliant: i64,
    expires_at: i64,
}

pub struct CompliantDeviceGraceGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
    window: Option<Window>,
}

impl CompliantDeviceGraceGuard {
    pub fn new(binding: Binding) -> Self {
        Self {
            binding,
            terminal: None,
            last_now: 0,
            window: None,
        }
    }

    /// Deliver terminal evidence even without a principal, clock or policy.
    /// Success here grants no access. A stronger fence can supersede a weaker one.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let reason = if live.wipe_fenced || self.terminal == Some(Denial::WipeFenced) {
            Denial::WipeFenced
        } else if live.retired || self.terminal == Some(Denial::Retired) {
            Denial::Retired
        } else if live.revoked || self.terminal == Some(Denial::Revoked) {
            Denial::Revoked
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Only Ok admits this request. Recheck on every access. Remediation
    /// permits compliant access but never replenishes this generation's grace.
    /// A failed check still respects trusted time and a stricter valid policy.
    pub fn evaluate(
        &mut self,
        live: Live,
        actor: Actor,
        policy: Policy,
        compliance: Compliance,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.observe(live)?;
        actor.require_direct_user(self.binding)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        if policy.tenant_id != self.binding.tenant_id
            || !(0..=MAX_GRACE_SECS).contains(&policy.grace_secs)
        {
            return Err(Denial::InvalidPolicy);
        }

        // Apply every valid tightening to the original anchor, even during
        // remediation. Neither retries nor a later relaxation can move it.
        if self.window.is_some() || compliance == Compliance::NonCompliant {
            let first = self.window.as_ref().map_or(now, |w| w.first_non_compliant);
            let deadline = first
                .checked_add(policy.grace_secs)
                .ok_or(Denial::InvalidClock)?;
            let window = self.window.get_or_insert(Window {
                first_non_compliant: first,
                expires_at: deadline,
            });
            window.expires_at = window.expires_at.min(deadline);
        }
        self.last_now = now;
        match compliance {
            Compliance::Compliant => Ok(Admission::Compliant),
            Compliance::TransientCheckError => Err(Denial::TransientCheckError),
            Compliance::NonCompliant => match &self.window {
                Some(window) if now < window.expires_at => Ok(Admission::Grace),
                _ => Err(Denial::Blocked),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Compliance::{Compliant, NonCompliant, TransientCheckError};

    const POLICY: Policy = Policy {
        tenant_id: 7,
        grace_secs: 10,
    };

    fn live() -> Live {
        Live {
            binding: Binding::new(7, 11, ActorId::new(13).unwrap(), Generation(2)).unwrap(),
            wipe_fenced: false,
            retired: false,
            revoked: false,
        }
    }

    fn actor() -> Actor {
        let binding = live().binding;
        Actor {
            tenant_id: Some(binding.tenant_id),
            user_id: binding.user_id,
            generation: binding.generation,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn guard() -> CompliantDeviceGraceGuard {
        CompliantDeviceGraceGuard::new(live().binding)
    }

    #[test]
    fn invalid_bindings_cannot_be_constructed() {
        let user = actor().user_id;
        for (tenant, device, generation) in
            [(0, 1, 1), (-1, 1, 1), (1, 0, 1), (1, -1, 1), (1, 1, 0)]
        {
            assert!(matches!(
                Binding::new(tenant, device, user, Generation(generation)),
                Err(Denial::BindingMismatch)
            ));
        }
    }

    #[test]
    fn foreign_evidence_cannot_set_or_read_a_fence() {
        let binding = live().binding;
        for other in [
            Binding {
                tenant_id: 8,
                ..binding
            },
            Binding {
                device_id: 12,
                ..binding
            },
            Binding {
                user_id: ActorId::new(14).unwrap(),
                ..binding
            },
            Binding {
                generation: Generation(3),
                ..binding
            },
        ] {
            let mut guard = guard();
            let foreign = Live {
                binding: other,
                wipe_fenced: true,
                ..live()
            };
            assert_eq!(guard.observe(foreign), Err(Denial::BindingMismatch));
            assert_eq!(
                guard.evaluate(live(), actor(), POLICY, Compliant, 0),
                Ok(Admission::Compliant)
            );
            assert_eq!(
                guard.observe(Live {
                    revoked: true,
                    ..live()
                }),
                Err(Denial::Revoked)
            );
            assert_eq!(
                guard.evaluate(foreign, actor(), POLICY, Compliant, -1),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(guard.observe(live()), Err(Denial::Revoked));
        }
    }

    #[test]
    fn clockless_events_upgrade_but_never_weaken_a_fence() {
        let mut guard = guard();
        let revoked = Live {
            revoked: true,
            ..live()
        };
        let retired = Live {
            retired: true,
            ..revoked
        };
        let wipe = Live {
            wipe_fenced: true,
            ..retired
        };
        for (event, reason) in [
            (revoked, Denial::Revoked),
            (retired, Denial::Retired),
            (revoked, Denial::Retired),
            (wipe, Denial::WipeFenced),
            (retired, Denial::WipeFenced),
            (live(), Denial::WipeFenced),
        ] {
            assert_eq!(guard.observe(event), Err(reason));
        }
    }

    #[test]
    fn matching_stops_precede_auth_clock_policy_and_check_errors() {
        let invalid = Policy {
            grace_secs: -1,
            ..POLICY
        };
        for (event, reason) in [
            (
                Live {
                    revoked: true,
                    ..live()
                },
                Denial::Revoked,
            ),
            (
                Live {
                    retired: true,
                    revoked: true,
                    ..live()
                },
                Denial::Retired,
            ),
            (
                Live {
                    wipe_fenced: true,
                    retired: true,
                    revoked: true,
                    ..live()
                },
                Denial::WipeFenced,
            ),
        ] {
            let mut guard = guard();
            let indirect = Actor {
                impersonated: true,
                ..actor()
            };
            assert_eq!(
                guard.evaluate(event, indirect, invalid, TransientCheckError, -1),
                Err(reason)
            );
            assert_eq!(
                guard.evaluate(live(), actor(), invalid, NonCompliant, i64::MAX),
                Err(reason)
            );
            assert_eq!(
                guard.evaluate(live(), actor(), POLICY, Compliant, 1),
                Err(reason)
            );
        }
    }

    #[test]
    fn only_the_direct_owner_can_start_grace_or_advance_time() {
        let mut guard = guard();
        for other in [
            Actor {
                tenant_id: None,
                ..actor()
            },
            Actor {
                tenant_id: Some(8),
                ..actor()
            },
            Actor {
                user_id: ActorId::new(14).unwrap(),
                ..actor()
            },
            Actor {
                generation: Generation(0),
                ..actor()
            },
            Actor {
                generation: Generation(3),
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
            assert_eq!(
                guard.evaluate(live(), other, POLICY, NonCompliant, 100),
                Err(Denial::Forbidden)
            );
        }
        assert!(guard.window.is_none());
        assert_eq!(
            guard.evaluate(live(), actor(), POLICY, NonCompliant, 0),
            Ok(Admission::Grace)
        );
    }

    #[test]
    fn grace_is_half_open_and_zero_blocks_immediately() {
        for grace_secs in [0, 1, MAX_GRACE_SECS] {
            let mut guard = guard();
            let policy = Policy {
                grace_secs,
                ..POLICY
            };
            if grace_secs > 0 {
                for now in [0, grace_secs - 1] {
                    assert_eq!(
                        guard.evaluate(live(), actor(), policy, NonCompliant, now),
                        Ok(Admission::Grace)
                    );
                }
            }
            assert_eq!(
                guard.evaluate(live(), actor(), policy, NonCompliant, grace_secs),
                Err(Denial::Blocked)
            );
            assert_eq!(
                guard.evaluate(live(), actor(), POLICY, NonCompliant, grace_secs),
                Err(Denial::Blocked)
            );
        }
    }

    #[test]
    fn retries_remediation_and_relaxation_never_buy_back_grace() {
        let mut guard = guard();
        let longer = Policy {
            grace_secs: MAX_GRACE_SECS,
            ..POLICY
        };
        for (now, policy, state, expected) in [
            (0, POLICY, Compliant, Ok(Admission::Compliant)),
            (100, POLICY, NonCompliant, Ok(Admission::Grace)),
            (105, POLICY, NonCompliant, Ok(Admission::Grace)),
            (106, POLICY, Compliant, Ok(Admission::Compliant)),
            (109, longer, NonCompliant, Ok(Admission::Grace)),
            (110, longer, NonCompliant, Err(Denial::Blocked)),
            (111, longer, Compliant, Ok(Admission::Compliant)),
            (112, longer, NonCompliant, Err(Denial::Blocked)),
        ] {
            assert_eq!(
                guard.evaluate(live(), actor(), policy, state, now),
                expected
            );
        }
    }

    #[test]
    fn tightening_uses_the_original_start_even_during_remediation() {
        let shorter = Policy {
            grace_secs: 4,
            ..POLICY
        };
        for (state, expected) in [
            (Compliant, Ok(Admission::Compliant)),
            (NonCompliant, Ok(Admission::Grace)),
            (TransientCheckError, Err(Denial::TransientCheckError)),
        ] {
            let mut guard = guard();
            assert_eq!(
                guard.evaluate(live(), actor(), POLICY, NonCompliant, 20),
                Ok(Admission::Grace)
            );
            assert_eq!(
                guard.evaluate(live(), actor(), shorter, state, 23),
                expected
            );
            assert_eq!(
                guard.evaluate(live(), actor(), POLICY, NonCompliant, 24),
                Err(Denial::Blocked)
            );
        }
    }

    #[test]
    fn transient_errors_deny_only_this_check_and_never_start_or_reset_grace() {
        let mut guard = guard();
        for (now, state, expected) in [
            (0, TransientCheckError, Err(Denial::TransientCheckError)),
            (30, NonCompliant, Ok(Admission::Grace)),
            (31, TransientCheckError, Err(Denial::TransientCheckError)),
            (39, NonCompliant, Ok(Admission::Grace)),
            (40, NonCompliant, Err(Denial::Blocked)),
            (41, TransientCheckError, Err(Denial::TransientCheckError)),
            (42, Compliant, Ok(Admission::Compliant)),
        ] {
            assert_eq!(
                guard.evaluate(live(), actor(), POLICY, state, now),
                expected
            );
        }
    }

    #[test]
    fn invalid_policy_and_clock_cannot_change_time_or_grace() {
        let mut guard = guard();
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(
                guard.evaluate(live(), actor(), POLICY, NonCompliant, now),
                Err(Denial::InvalidClock)
            );
        }
        for (tenant_id, grace_secs) in [(8, 0), (7, -1), (7, MAX_GRACE_SECS + 1), (7, i64::MAX)] {
            let policy = Policy {
                tenant_id,
                grace_secs,
            };
            assert_eq!(
                guard.evaluate(live(), actor(), policy, NonCompliant, 100),
                Err(Denial::InvalidPolicy)
            );
        }
        assert!(guard.window.is_none());
        assert_eq!(guard.last_now, 0);
        assert_eq!(
            guard.evaluate(live(), actor(), POLICY, NonCompliant, 1),
            Ok(Admission::Grace)
        );
        let foreign = Policy {
            tenant_id: 8,
            grace_secs: 0,
        };
        assert_eq!(
            guard.evaluate(live(), actor(), foreign, Compliant, 100),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            guard.evaluate(live(), actor(), POLICY, NonCompliant, i64::MAX),
            Err(Denial::InvalidClock)
        );
        assert_eq!(guard.last_now, 1);
        assert_eq!(
            guard.evaluate(live(), actor(), POLICY, NonCompliant, 10),
            Ok(Admission::Grace)
        );
        assert_eq!(
            guard.evaluate(live(), actor(), POLICY, NonCompliant, 11),
            Err(Denial::Blocked)
        );
        assert_eq!(
            guard.evaluate(live(), actor(), POLICY, NonCompliant, 10),
            Err(Denial::InvalidClock)
        );
    }
}
