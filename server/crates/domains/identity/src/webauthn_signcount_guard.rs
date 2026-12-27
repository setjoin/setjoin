//! WebAuthn §7.2 counter checks for one credential under the identity fence.
//! Supply only server-owned state and signature-verified counters bound to the
//! same credential. The caller checks RP, origin, flags and one-time challenge
//! use, including for counterless passkeys. Never feed unsigned client input
//! into a terminal decision.
//!
//! Serialize ceremonies and persist the accepted count and any terminal
//! evidence (even on denial) before releasing the fence. A generation change
//! must not reset a credential's counter or reopen a flagged credential.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};

/// Internal reasons only. Return a uniform refusal to the client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    ZeroCounterDenied,
    CloneSuspected,
    Revoked,
}

#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
    cred_id_sha256: CtOutput<Sha256>,
}

impl Binding {
    /// Use the server-computed SHA-256 of the decoded credential ID.
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        generation: Generation,
        cred_id_sha256: [u8; 32],
    ) -> Result<Self, Denial> {
        let cred_id_sha256 = CtOutput::<Sha256>::new(cred_id_sha256.into());
        if tenant_id <= 0
            || generation == Generation(0)
            || cred_id_sha256 == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            generation,
            cred_id_sha256,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Status {
    Active,
    Disabled,
    CloneSuspected,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
}

/// Fresh server decision for this exact authenticator. Opt in only for
/// approved counterless roaming or synced passkeys.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: &'a Binding,
    pub allow_zero_counter: bool,
}

#[derive(Clone, Copy)]
struct Actor {
    domain_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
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
        if self.domain_id != Some(binding.tenant_id)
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

pub struct Guard {
    binding: Binding,
    stored_count: u32,
    last_now: i64,
    clone_suspected: bool,
    revoked: bool,
}

impl Guard {
    /// Initialize only from a live, unflagged registration and its durable count.
    pub fn new(binding: Binding, stored_count: u32) -> Self {
        Self {
            binding,
            stored_count,
            last_now: 0,
            clone_suspected: false,
            revoked: false,
        }
    }

    /// Observe terminal evidence without an actor or clock. Pass None for a
    /// status-only notification. Success never grants access or advances state.
    pub fn observe(&mut self, live: Live<'_>, new_count: Option<u32>) -> Result<(), Denial> {
        if live.binding != &self.binding {
            return Err(Denial::InvalidBinding);
        }
        // Keep both signals when a revoked key also produces a regression.
        match live.status {
            Status::Revoked => self.revoked = true,
            Status::CloneSuspected => self.clone_suspected = true,
            Status::Active | Status::Disabled => {}
        }
        if self.stored_count != 0 && new_count.is_some_and(|n| n <= self.stored_count) {
            self.clone_suspected = true;
        }
        if self.clone_suspected {
            return Err(Denial::CloneSuspected);
        }
        if self.revoked {
            return Err(Denial::Revoked);
        }
        if live.status == Status::Disabled {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Return the count to persist. Use trusted Unix seconds and pass None
    /// when the current authenticator policy cannot be established.
    pub fn verify(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        new_count: u32,
        policy: Option<Policy<'_>>,
        now: i64,
    ) -> Result<u32, Denial> {
        self.verify_for(user.into(), live, new_count, policy, now)
    }

    fn verify_for(
        &mut self,
        actor: Actor,
        live: Live<'_>,
        new_count: u32,
        policy: Option<Policy<'_>>,
        now: i64,
    ) -> Result<u32, Denial> {
        self.observe(live, Some(new_count))?;
        actor.require_direct_user(&self.binding)?;
        if now < 0 || now < self.last_now || now == i64::MAX {
            return Err(Denial::InvalidClock);
        }
        let policy = policy
            .filter(|p| p.binding == &self.binding)
            .ok_or(Denial::InvalidPolicy)?;
        // A reset from a positive count already latched in observe.
        if new_count == 0 && !policy.allow_zero_counter {
            return Err(Denial::ZeroCounterDenied);
        }
        self.stored_count = new_count;
        self.last_now = now;
        Ok(new_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> Actor {
        Actor {
            domain_id: Some(7),
            user_id: ActorId::new(11).unwrap(),
            generation: Generation(3),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn key() -> Binding {
        Binding::new(7, owner().user_id, Generation(3), [1; 32]).unwrap()
    }

    fn active(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Active,
        }
    }

    fn strict(binding: &Binding) -> Option<Policy<'_>> {
        Some(Policy {
            binding,
            allow_zero_counter: false,
        })
    }

    #[test]
    fn binding_requires_tenant_generation_and_nonzero_digest() {
        let user = owner().user_id;
        for (tenant, generation, digest) in [
            (0, 3, [1; 32]),
            (-1, 3, [1; 32]),
            (7, 0, [1; 32]),
            (7, 3, [0; 32]),
        ] {
            assert_eq!(
                Binding::new(tenant, user, Generation(generation), digest).err(),
                Some(Denial::InvalidBinding)
            );
        }
    }

    #[test]
    fn foreign_evidence_cannot_set_or_probe_latches_or_supply_policy() {
        let binding = key();
        let actor = owner();
        let mut digest = [1; 32];
        digest[31] = 2;
        for foreign in [
            Binding::new(8, actor.user_id, actor.generation, [1; 32]).unwrap(),
            Binding::new(7, ActorId::new(12).unwrap(), actor.generation, [1; 32]).unwrap(),
            Binding::new(7, actor.user_id, Generation(4), [1; 32]).unwrap(),
            Binding::new(7, actor.user_id, actor.generation, digest).unwrap(),
        ] {
            let mut guard = Guard::new(binding.clone(), 5);
            let revoked = Live {
                binding: &foreign,
                status: Status::Revoked,
            };
            assert_eq!(guard.observe(revoked, Some(4)), Err(Denial::InvalidBinding));
            assert_eq!(
                guard.verify_for(actor, active(&binding), 12, strict(&foreign), 50),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                guard.verify_for(actor, active(&binding), 6, strict(&binding), 1),
                Ok(6)
            );
            assert_eq!(
                guard.observe(active(&binding), Some(6)),
                Err(Denial::CloneSuspected)
            );
            assert_eq!(
                guard.verify_for(actor, active(&foreign), 7, None, -1),
                Err(Denial::InvalidBinding)
            );
        }
    }

    #[test]
    fn zero_is_opt_in_only_until_the_first_positive_count() {
        let binding = key();
        let live = active(&binding);
        let allow = Some(Policy {
            binding: &binding,
            allow_zero_counter: true,
        });
        let mut guard = Guard::new(binding.clone(), 0);
        assert_eq!(
            guard.verify_for(owner(), live, 0, strict(&binding), 90),
            Err(Denial::ZeroCounterDenied)
        );
        for now in [0, 1] {
            assert_eq!(guard.verify_for(owner(), live, 0, allow, now), Ok(0));
        }
        assert_eq!(
            guard.verify_for(owner(), live, 1, strict(&binding), 1),
            Ok(1)
        );
        assert_eq!(guard.verify_for(owner(), live, 9, allow, 1), Ok(9));
        assert_eq!(
            guard.verify_for(owner(), live, 0, allow, 2),
            Err(Denial::CloneSuspected)
        );
        assert_eq!(
            guard.verify_for(owner(), live, 10, allow, 3),
            Err(Denial::CloneSuspected)
        );
        assert_eq!((guard.stored_count, guard.last_now), (9, 1));
    }

    #[test]
    fn regression_latches_before_eligibility_clock_and_policy() {
        let binding = key();
        let live = active(&binding);
        let guest = Actor {
            guest: true,
            ..owner()
        };
        for count in [0, 4, 5] {
            for (actor, status, now, policy) in [
                (guest, Status::Active, 2, strict(&binding)),
                (owner(), Status::Disabled, 2, strict(&binding)),
                (owner(), Status::Active, -1, strict(&binding)),
                (owner(), Status::Active, i64::MAX, strict(&binding)),
                (owner(), Status::Active, 2, None),
                (owner(), Status::Active, 2, strict(&binding)),
            ] {
                let mut guard = Guard::new(binding.clone(), 5);
                assert_eq!(
                    guard.verify_for(actor, Live { status, ..live }, count, policy, now),
                    Err(Denial::CloneSuspected)
                );
                assert_eq!(
                    guard.verify_for(owner(), live, 6, strict(&binding), 3),
                    Err(Denial::CloneSuspected)
                );
                assert_eq!((guard.stored_count, guard.last_now), (5, 0));
            }
        }
    }

    #[test]
    fn terminal_status_needs_no_clock_and_survives_stale_active_snapshots() {
        let binding = key();
        let live = active(&binding);
        let disabled = Live {
            status: Status::Disabled,
            ..live
        };
        let agent = Actor {
            agent: true,
            ..owner()
        };
        for (status, reason) in [
            (Status::Revoked, Denial::Revoked),
            (Status::CloneSuspected, Denial::CloneSuspected),
        ] {
            let evidence = Live { status, ..live };
            let mut guard = Guard::new(binding.clone(), 5);
            assert_eq!(guard.observe(evidence, None), Err(reason));
            assert_eq!(guard.verify_for(agent, disabled, 7, None, -1), Err(reason));
            assert_eq!(
                guard.verify_for(owner(), live, 7, strict(&binding), 1),
                Err(reason)
            );

            let mut guard = Guard::new(binding.clone(), 5);
            assert_eq!(guard.verify_for(agent, evidence, 7, None, -1), Err(reason));
            assert_eq!(guard.observe(live, None), Err(reason));
        }
        let mut guard = Guard::new(binding.clone(), 5);
        let revoked = Live {
            status: Status::Revoked,
            ..live
        };
        assert_eq!(guard.observe(revoked, Some(5)), Err(Denial::CloneSuspected));
        assert!(guard.revoked && guard.clone_suspected);
    }

    #[test]
    fn only_direct_current_owner_can_advance() {
        let binding = key();
        let mut guard = Guard::new(binding.clone(), 0);
        let live = active(&binding);
        let user = owner();
        for actor in [
            Actor {
                domain_id: None,
                ..user
            },
            Actor {
                domain_id: Some(8),
                ..user
            },
            Actor {
                user_id: ActorId::new(12).unwrap(),
                ..user
            },
            Actor {
                generation: Generation(0),
                ..user
            },
            Actor {
                generation: Generation(2),
                ..user
            },
            Actor {
                guest: true,
                ..user
            },
            Actor {
                impersonated: true,
                ..user
            },
            Actor {
                agent: true,
                ..user
            },
        ] {
            assert_eq!(
                guard.verify_for(actor, live, 8, strict(&binding), 50),
                Err(Denial::Forbidden)
            );
        }
        let disabled = Live {
            status: Status::Disabled,
            ..live
        };
        assert_eq!(
            guard.verify_for(user, disabled, 8, strict(&binding), 50),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.verify_for(user, live, 1, strict(&binding), 0), Ok(1));
    }

    #[test]
    fn failed_checks_and_observation_cannot_advance_clock_or_counter() {
        let binding = key();
        let live = active(&binding);
        let policy = strict(&binding);
        let mut guard = Guard::new(binding.clone(), 0);
        assert_eq!(guard.observe(live, Some(10)), Ok(()));
        assert_eq!(guard.verify_for(owner(), live, 2, policy, 5), Ok(2));
        for now in [-1, 4, i64::MAX] {
            assert_eq!(
                guard.verify_for(owner(), live, 9, policy, now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(
            guard.verify_for(owner(), live, 9, None, 90),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!((guard.stored_count, guard.last_now), (2, 5));
        assert_eq!(
            guard.verify_for(owner(), live, u32::MAX, policy, 5),
            Ok(u32::MAX)
        );
        assert_eq!(
            guard.verify_for(owner(), live, u32::MAX, policy, 6),
            Err(Denial::CloneSuspected)
        );
        assert_eq!(guard.stored_count, u32::MAX);
    }
}
