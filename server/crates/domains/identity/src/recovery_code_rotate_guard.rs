//! Serialize recovery rotations and terminal observations under the identity
//! fence, with one guard per tenant. Load committed state before admitting
//! requests. The durable authority still owns proof consumption, replacement
//! and generation in one transaction. Withhold codes on any uncertain outcome
//! and keep rotation closed until the guard and durable state agree.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_authz::session_step_up_guard::{
    Sensitivity, SessionBinding, SessionStatus, SessionStepUpGuard, StepUpEvidence, MAX_AGE_SECS,
};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::HashMap;

pub const MAX_USERS_PER_TENANT: usize = 16_384;
pub const MAX_COOLDOWN_SECS: i64 = 86_400;

/// Uniform refusal, including for unknown, superseded and revoked batches.
#[derive(Debug, Eq, PartialEq)]
pub struct Denied;

type Digest = CtOutput<Sha256>;

fn digest(bytes: [u8; 32]) -> Result<Digest, Denied> {
    let value = Digest::new(bytes.into());
    if value == Digest::new([0; 32].into()) {
        return Err(Denied);
    }
    Ok(value)
}

/// Derive the fingerprint server-side so the same batch for the same owner
/// compares equal across generations. Never accept client-selected digests.
#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
    batch_digest: Digest,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        generation: Generation,
        batch_digest: [u8; 32],
    ) -> Result<Self, Denied> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denied);
        }
        Ok(Self {
            tenant_id,
            user_id,
            generation,
            batch_digest: digest(batch_digest)?,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Status {
    Active,
    Invalidated,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Exclusive expiry, in 1..=MAX_AGE_SECS as in the session guard.
    pub max_auth_age_secs: i64,
    pub cooldown_secs: i64,
}

/// Fresh server-side evidence independent of the requesting session.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub enabled: bool,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
struct Actor {
    tenant_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
    auth_time: Option<i64>,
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
            auth_time: user.audit_meta().auth_time,
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: &Binding) -> Result<(), Denied> {
        if self.tenant_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denied);
        }
        Ok(())
    }
}

/// Restore the last committed rotation, including the cooldown in force
/// when the old batch was invalidated. All times are trusted Unix seconds.
pub struct PreviousRotation {
    invalidated: Digest,
    rotated_at: i64,
    cooldown_until: i64,
}

impl PreviousRotation {
    pub fn new(
        invalidated_digest: [u8; 32],
        rotated_at: i64,
        cooldown_secs: i64,
    ) -> Result<Self, Denied> {
        Ok(Self {
            invalidated: digest(invalidated_digest)?,
            rotated_at,
            cooldown_until: deadline(rotated_at, cooldown_secs)?,
        })
    }
}

fn deadline(now: i64, cooldown_secs: i64) -> Result<i64, Denied> {
    if now < 0 || !(1..=MAX_COOLDOWN_SECS).contains(&cooldown_secs) {
        return Err(Denied);
    }
    now.checked_add(cooldown_secs).ok_or(Denied)
}

struct Account {
    binding: Binding,
    status: Status,
    previous: Option<PreviousRotation>,
    last_seen: i64,
}

impl Account {
    fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denied> {
        if self.binding != *binding || self.status != Status::Active {
            return Err(Denied);
        }
        if status != Status::Active {
            self.status = status;
            return Err(Denied);
        }
        Ok(())
    }
}

pub struct RecoveryCodeRotateGuard {
    tenant_id: i64,
    capacity: usize,
    accounts: HashMap<ActorId, Account>,
}

impl RecoveryCodeRotateGuard {
    pub fn new(tenant_id: i64, capacity: usize) -> Result<Self, Denied> {
        if tenant_id <= 0 || !(1..=MAX_USERS_PER_TENANT).contains(&capacity) {
            return Err(Denied);
        }
        Ok(Self {
            tenant_id,
            capacity,
            accounts: HashMap::new(),
        })
    }

    /// Seed each owner exactly once from authority. Supply None only for
    /// initial issuance. Never evict a user or refresh from a stale snapshot.
    pub fn register(
        &mut self,
        binding: Binding,
        status: Status,
        previous: Option<PreviousRotation>,
    ) -> Result<(), Denied> {
        if binding.tenant_id != self.tenant_id {
            return Err(Denied);
        }
        if let Some(account) = self.accounts.get_mut(&binding.user_id) {
            // A duplicate seed can still carry authoritative revocation.
            account.observe(&binding, status)?;
            return Err(Denied);
        }
        if self.accounts.len() >= self.capacity
            || previous.as_ref().is_some_and(|p| {
                binding.generation == Generation(1) || p.invalidated == binding.batch_digest
            })
        {
            return Err(Denied);
        }
        self.accounts.try_reserve(1).map_err(|_| Denied)?;
        self.accounts.insert(
            binding.user_id,
            Account {
                binding,
                status,
                last_seen: previous.as_ref().map_or(0, |p| p.rotated_at),
                previous,
            },
        );
        Ok(())
    }

    /// Apply trusted lifecycle evidence even in the absence of a session.
    /// A matching terminal notice takes effect despite returning Err.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denied> {
        self.current(binding, status).map(|_| ())
    }

    fn current(&mut self, binding: &Binding, status: Status) -> Result<&mut Account, Denied> {
        if binding.tenant_id != self.tenant_id {
            return Err(Denied);
        }
        let account = self.accounts.get_mut(&binding.user_id).ok_or(Denied)?;
        account.observe(binding, status)?;
        Ok(account)
    }

    /// Use the same live gate admission for user and proof. Supply the
    /// session's existing guard after applying all session lifecycle events.
    /// Only a confirmed MFA ceremony qualifies, never a recovery-only login.
    pub fn rotate(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        session: &mut SessionStepUpGuard,
        proof: StepUpEvidence<'_>,
        next_digest: [u8; 32],
        now: i64,
    ) -> Result<Generation, Denied> {
        let actor = Actor::from(user);
        self.rotate_for(actor, live, next_digest, now, || {
            if proof.authorized.context().auth_time() != actor.auth_time {
                return Err(Denied);
            }
            let binding = SessionBinding::new(
                live.binding.tenant_id,
                live.binding.user_id.get(),
                proof.authorized.token_id(),
                live.binding.generation.0,
            )
            .map_err(|_| Denied)?;
            session
                .check(
                    &binding,
                    SessionStatus::ActiveDirectUser,
                    proof,
                    Sensitivity::Sensitive,
                    live.policy.max_auth_age_secs,
                    now,
                )
                .map_err(|_| Denied)
        })
    }

    fn rotate_for(
        &mut self,
        actor: Actor,
        live: Live<'_>,
        next_digest: [u8; 32],
        now: i64,
        confirm_mfa: impl FnOnce() -> Result<(), Denied>,
    ) -> Result<Generation, Denied> {
        // Binding and terminal evidence precede even an unusable clock,
        // malformed replacement, ineligible actor or exhausted generation.
        let account = self.current(live.binding, live.status)?;
        actor.require_direct_user(live.binding)?;
        let policy = live.policy;
        let cooldown_until = deadline(now, policy.cooldown_secs)?;
        if now < account.last_seen
            || !live.enabled
            || !(1..=MAX_AGE_SECS).contains(&policy.max_auth_age_secs)
        {
            return Err(Denied);
        }
        let auth_time = actor.auth_time.ok_or(Denied)?;
        if auth_time <= 0 || auth_time > now {
            return Err(Denied);
        }
        let expires_at = auth_time
            .checked_add(policy.max_auth_age_secs)
            .ok_or(Denied)?;
        let generation = Generation(live.binding.generation.0.checked_add(1).ok_or(Denied)?);
        let next = digest(next_digest)?;
        let mut reused = next == account.binding.batch_digest;
        if let Some(previous) = &account.previous {
            // Neither a policy relaxation nor a clock rollback can shorten
            // an existing cooldown. A stricter current policy also applies.
            if now < previous.cooldown_until
                || now < deadline(previous.rotated_at, policy.cooldown_secs)?
            {
                return Err(Denied);
            }
            reused |= next == previous.invalidated;
        }
        if reused {
            return Err(Denied);
        }
        if now >= expires_at {
            // A backward clock must never revive an expired ceremony.
            account.last_seen = now;
            return Err(Denied);
        }
        confirm_mfa()?;

        // The single current generation is a permanent fence against every
        // older binding. No allocation or fallible operation after admission.
        account.previous = Some(PreviousRotation {
            invalidated: std::mem::replace(&mut account.binding.batch_digest, next),
            rotated_at: now,
            cooldown_until,
        });
        account.binding.generation = generation;
        account.last_seen = now;
        Ok(generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Status::{Active, Compromised, Invalidated, Revoked};

    const POLICY: Policy = Policy {
        max_auth_age_secs: 30,
        cooldown_secs: 10,
    };
    const FIRST: [u8; 32] = [1; 32];
    const SECOND: [u8; 32] = [2; 32];
    const THIRD: [u8; 32] = [3; 32];

    fn batch(generation: u64, fingerprint: [u8; 32]) -> Binding {
        Binding::new(
            1,
            ActorId::new(7).unwrap(),
            Generation(generation),
            fingerprint,
        )
        .unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Active,
            enabled: true,
            policy: POLICY,
        }
    }

    fn actor(binding: &Binding) -> Actor {
        Actor {
            tenant_id: Some(binding.tenant_id),
            user_id: binding.user_id,
            generation: binding.generation,
            guest: false,
            impersonated: false,
            agent: false,
            auth_time: Some(100),
        }
    }

    fn seeded(binding: &Binding) -> RecoveryCodeRotateGuard {
        let mut guard = RecoveryCodeRotateGuard::new(binding.tenant_id, 1).unwrap();
        guard.register(binding.clone(), Active, None).unwrap();
        guard
    }

    fn rotate(
        guard: &mut RecoveryCodeRotateGuard,
        binding: &Binding,
        next: [u8; 32],
        now: i64,
    ) -> Result<Generation, Denied> {
        guard.rotate_for(actor(binding), live(binding), next, now, || Ok(()))
    }

    #[test]
    fn rejects_invalid_inputs_without_spending_capacity() {
        let b = batch(1, FIRST);
        for id in [-1, 0] {
            assert!(RecoveryCodeRotateGuard::new(id, 1).is_err());
            assert!(Binding::new(id, b.user_id, b.generation, FIRST).is_err());
        }
        for capacity in [0, MAX_USERS_PER_TENANT + 1, usize::MAX] {
            assert!(RecoveryCodeRotateGuard::new(1, capacity).is_err());
        }
        assert!(Binding::new(1, b.user_id, Generation(0), FIRST).is_err());
        assert!(Binding::new(1, b.user_id, b.generation, [0; 32]).is_err());
        assert!(PreviousRotation::new([0; 32], 0, 1).is_err());
        assert!(PreviousRotation::new(FIRST, -1, 1).is_err());
        assert!(PreviousRotation::new(FIRST, i64::MAX, 1).is_err());

        let mut guard = RecoveryCodeRotateGuard::new(1, 1).unwrap();
        let foreign = Binding {
            tenant_id: 2,
            ..b.clone()
        };
        assert_eq!(guard.register(foreign, Active, None), Err(Denied));
        let reused = PreviousRotation::new(SECOND, 0, 1).unwrap();
        assert_eq!(
            guard.register(batch(2, SECOND), Active, Some(reused)),
            Err(Denied)
        );
        assert_eq!(rotate(&mut guard, &b, SECOND, 100), Err(Denied));
        guard.register(b.clone(), Active, None).unwrap();
        assert_eq!(rotate(&mut guard, &b, [0; 32], 100), Err(Denied));
        assert_eq!(rotate(&mut guard, &b, FIRST, 100), Err(Denied));
        assert_eq!(rotate(&mut guard, &b, SECOND, 100), Ok(Generation(2)));
    }

    #[test]
    fn only_the_direct_owner_and_confirmed_step_up_can_rotate() {
        let b = batch(1, FIRST);
        let owner = actor(&b);
        let mut guard = seeded(&b);
        for wrong in [
            Actor {
                tenant_id: None,
                ..owner
            },
            Actor {
                tenant_id: Some(2),
                ..owner
            },
            Actor {
                user_id: ActorId::new(8).unwrap(),
                ..owner
            },
            Actor {
                generation: Generation(0),
                ..owner
            },
            Actor {
                generation: Generation(2),
                ..owner
            },
            Actor {
                guest: true,
                ..owner
            },
            Actor {
                impersonated: true,
                ..owner
            },
            Actor {
                agent: true,
                ..owner
            },
            Actor {
                auth_time: None,
                ..owner
            },
            Actor {
                auth_time: Some(-1),
                ..owner
            },
            Actor {
                auth_time: Some(0),
                ..owner
            },
            Actor {
                auth_time: Some(101),
                ..owner
            },
        ] {
            assert_eq!(
                guard.rotate_for(wrong, live(&b), SECOND, 100, || Ok(())),
                Err(Denied)
            );
        }
        let disabled = Live {
            enabled: false,
            ..live(&b)
        };
        assert_eq!(
            guard.rotate_for(owner, disabled, SECOND, 100, || Ok(())),
            Err(Denied)
        );
        assert_eq!(
            guard.rotate_for(owner, live(&b), SECOND, 100, || Err(Denied)),
            Err(Denied)
        );
        assert_eq!(rotate(&mut guard, &b, SECOND, 100), Ok(Generation(2)));
    }

    #[test]
    fn auth_expiry_is_exclusive_and_rollback_cannot_revive_it() {
        let b = batch(1, FIRST);
        assert_eq!(rotate(&mut seeded(&b), &b, SECOND, 129), Ok(Generation(2)));
        let mut guard = seeded(&b);
        for now in [130, 129] {
            assert_eq!(rotate(&mut guard, &b, SECOND, now), Err(Denied));
        }
        let fresh = Actor {
            auth_time: Some(130),
            ..actor(&b)
        };
        assert_eq!(
            guard.rotate_for(fresh, live(&b), SECOND, 130, || Ok(())),
            Ok(Generation(2))
        );
    }

    #[test]
    fn policy_is_never_clamped_and_bad_clocks_do_not_poison_the_batch() {
        let b = batch(1, FIRST);
        let mut guard = seeded(&b);
        for (age, cooldown) in [
            (-1, 1),
            (0, 1),
            (MAX_AGE_SECS + 1, 1),
            (1, -1),
            (1, 0),
            (1, MAX_COOLDOWN_SECS + 1),
        ] {
            let policy = Policy {
                max_auth_age_secs: age,
                cooldown_secs: cooldown,
            };
            let evidence = Live { policy, ..live(&b) };
            assert_eq!(
                guard.rotate_for(actor(&b), evidence, SECOND, 100, || Ok(())),
                Err(Denied)
            );
        }
        for now in [
            i64::MIN,
            -1,
            0,
            i64::MAX - POLICY.cooldown_secs + 1,
            i64::MAX,
        ] {
            assert_eq!(rotate(&mut guard, &b, SECOND, now), Err(Denied));
        }
        let safe = i64::MAX - POLICY.cooldown_secs;
        let overflow = Actor {
            auth_time: Some(safe),
            ..actor(&b)
        };
        assert_eq!(
            guard.rotate_for(overflow, live(&b), SECOND, safe, || Ok(())),
            Err(Denied)
        );
        let limits = Policy {
            max_auth_age_secs: MAX_AGE_SECS,
            cooldown_secs: MAX_COOLDOWN_SECS,
        };
        let evidence = Live {
            policy: limits,
            ..live(&b)
        };
        assert_eq!(
            guard.rotate_for(actor(&b), evidence, SECOND, 100, || Ok(())),
            Ok(Generation(2))
        );
    }

    #[test]
    fn matching_terminal_evidence_precedes_every_fallible_rotation_check() {
        for status in [Invalidated, Revoked, Compromised] {
            for now in [i64::MIN, -1, 100, i64::MAX] {
                let b = batch(1, FIRST);
                let mut guard = seeded(&b);
                let bad = Live {
                    binding: &b,
                    status,
                    enabled: false,
                    policy: Policy {
                        max_auth_age_secs: 0,
                        cooldown_secs: i64::MAX,
                    },
                };
                let guest = Actor {
                    guest: true,
                    ..actor(&b)
                };
                assert_eq!(
                    guard.rotate_for(guest, bad, [0; 32], now, || unreachable!()),
                    Err(Denied)
                );
                assert_eq!(guard.observe(&b, Revoked), Err(Denied));
                assert_eq!(guard.observe(&b, Active), Err(Denied));
                assert_eq!(guard.register(b.clone(), Active, None), Err(Denied));
                assert_eq!(rotate(&mut guard, &b, SECOND, 100), Err(Denied));
                assert!(guard.accounts.get(&b.user_id).unwrap().status == status);
            }
        }
    }

    #[test]
    fn foreign_or_stale_evidence_cannot_change_the_current_batch() {
        let b = batch(3, FIRST);
        let mut guard = seeded(&b);
        for other in [
            Binding {
                tenant_id: 2,
                ..b.clone()
            },
            Binding {
                user_id: ActorId::new(8).unwrap(),
                ..b.clone()
            },
            batch(2, FIRST),
            batch(4, FIRST),
            batch(3, SECOND),
        ] {
            assert_eq!(guard.observe(&other, Compromised), Err(Denied));
            assert_eq!(rotate(&mut guard, &other, THIRD, 100), Err(Denied));
        }
        assert_eq!(rotate(&mut guard, &b, SECOND, 100), Ok(Generation(4)));
    }

    #[test]
    fn rotation_fences_all_older_generations_and_blocks_digest_recycling() {
        let first = batch(1, FIRST);
        let second = batch(2, SECOND);
        let mut guard = seeded(&first);
        assert_eq!(rotate(&mut guard, &first, SECOND, 100), Ok(Generation(2)));
        assert_eq!(guard.observe(&first, Revoked), Err(Denied));
        assert_eq!(rotate(&mut guard, &first, THIRD, 110), Err(Denied));
        for now in [99, 100, 109] {
            assert_eq!(rotate(&mut guard, &second, THIRD, now), Err(Denied));
        }
        for reused in [FIRST, SECOND] {
            assert_eq!(rotate(&mut guard, &second, reused, 110), Err(Denied));
        }
        assert_eq!(rotate(&mut guard, &second, THIRD, 110), Ok(Generation(3)));
        for old in [first, second] {
            assert_eq!(guard.register(old.clone(), Active, None), Err(Denied));
            assert_eq!(guard.observe(&old, Active), Err(Denied));
        }
        assert_eq!(guard.observe(&batch(3, THIRD), Active), Ok(()));
    }

    #[test]
    fn restored_cooldown_honors_both_old_and_current_policy() {
        let b = batch(2, SECOND);
        for (old, current) in [(10, 1), (1, 10)] {
            let mut guard = RecoveryCodeRotateGuard::new(1, 2).unwrap();
            let previous = PreviousRotation::new(FIRST, 100, old).unwrap();
            guard.register(b.clone(), Active, Some(previous)).unwrap();
            let mut evidence = live(&b);
            evidence.policy.cooldown_secs = current;
            assert_eq!(
                guard.rotate_for(actor(&b), evidence, THIRD, 109, || Ok(())),
                Err(Denied)
            );
            assert_eq!(
                guard.rotate_for(actor(&b), evidence, FIRST, 110, || Ok(())),
                Err(Denied)
            );
            assert_eq!(
                guard.rotate_for(actor(&b), evidence, THIRD, 110, || Ok(())),
                Ok(Generation(3))
            );
        }
    }

    #[test]
    fn generation_exhaustion_never_wraps_or_masks_terminal_evidence() {
        let b = batch(u64::MAX - 1, FIRST);
        let mut guard = seeded(&b);
        assert_eq!(
            rotate(&mut guard, &b, SECOND, 100),
            Ok(Generation(u64::MAX))
        );
        let last = batch(u64::MAX, SECOND);
        assert_eq!(
            guard.rotate_for(actor(&last), live(&last), THIRD, 110, || unreachable!()),
            Err(Denied)
        );
        assert_eq!(guard.observe(&last, Active), Ok(()));
        let bad = Live {
            status: Invalidated,
            ..live(&last)
        };
        assert_eq!(
            guard.rotate_for(actor(&last), bad, THIRD, 101, || unreachable!()),
            Err(Denied)
        );
        assert_eq!(guard.observe(&last, Active), Err(Denied));
    }

    #[test]
    fn cooldown_and_clock_are_isolated_per_owner_at_the_last_safe_second() {
        let b = batch(1, FIRST);
        let other = Binding {
            user_id: ActorId::new(8).unwrap(),
            ..b.clone()
        };
        let mut guard = RecoveryCodeRotateGuard::new(1, 2).unwrap();
        for binding in [&b, &other] {
            guard.register(binding.clone(), Active, None).unwrap();
        }
        let late = Actor {
            auth_time: Some(i64::MAX - POLICY.max_auth_age_secs),
            ..actor(&b)
        };
        let now = i64::MAX - POLICY.cooldown_secs;
        assert_eq!(
            guard.rotate_for(late, live(&b), SECOND, now, || Ok(())),
            Ok(Generation(2))
        );
        assert_eq!(rotate(&mut guard, &other, SECOND, 100), Ok(Generation(2)));
        assert_eq!(guard.observe(&batch(2, SECOND), Compromised), Err(Denied));
        assert_eq!(guard.observe(&batch(2, SECOND), Active), Err(Denied));
        let other_next = Binding {
            user_id: other.user_id,
            ..batch(2, SECOND)
        };
        assert_eq!(
            rotate(&mut guard, &other_next, THIRD, 110),
            Ok(Generation(3))
        );
    }

    #[test]
    fn capacity_never_evicts_a_tombstone_or_leaks_across_tenants() {
        let b = batch(1, FIRST);
        let mut guard = seeded(&b);
        assert_eq!(guard.register(b.clone(), Revoked, None), Err(Denied));
        let other = Binding {
            user_id: ActorId::new(8).unwrap(),
            ..b.clone()
        };
        assert_eq!(guard.register(other, Active, None), Err(Denied));
        assert_eq!(guard.observe(&b, Active), Err(Denied));
        let separate = Binding { tenant_id: 2, ..b };
        assert_eq!(
            rotate(&mut seeded(&separate), &separate, SECOND, 100),
            Ok(Generation(2))
        );
        assert_eq!(format!("{Denied:?}"), "Denied");
    }
}
