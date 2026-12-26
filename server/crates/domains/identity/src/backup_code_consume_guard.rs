//! Serialize all backup-code events through one guard per tenant. Feed committed
//! batches in order under the owner lock. Supply the live binding and verified
//! pending actor independently of request fields. Digests are server-derived,
//! binding-specific 32-byte verifiers, never client-supplied hashes or raw codes.
//!
//! This local guard cannot replace the durable claim. On state loss keep recovery
//! closed until authoritative batches, spent codes and lockouts are accounted for.
//! A successful consume spends the slot even if subsequent MFA completion fails.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::HashMap;
use subtle::{Choice, ConstantTimeEq};

/// Matches the recovery issuer's batch size. Smaller remaining sets are valid.
pub const MAX_CODES: usize = 10;
pub const MAX_USERS_PER_TENANT: usize = 16_384;
pub const MAX_FAILURES: u8 = 10;
pub const MAX_LOCK_SECS: i64 = 86_400;

/// All refusals have the same public shape, including replay and lockout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub generation: Generation,
    pub batch_id: [u8; 16],
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Origin {
    DirectUser,
    Guest,
    Impersonation,
    Agent,
}

/// Server projection of the signed mfa_pending principal after live admission.
#[derive(Clone, Copy)]
pub struct PendingActor {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub origin: Origin,
}

impl PendingActor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denied> {
        if self.origin != Origin::DirectUser
            || self.tenant_id != binding.tenant_id
            || self.user_id != binding.user_id
        {
            return Err(Denied);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_users: usize,
    /// The threshold failure starts the first lock. Each subsequent failure
    /// after unlocking doubles the delay up to max_lock_secs.
    pub failure_limit: u8,
    pub initial_lock_secs: i64,
    pub max_lock_secs: i64,
}

#[derive(Default)]
struct Budget {
    last_seen: i64,
    failures: u8,
    delay: i64,
    locked_until: i64,
}

impl Budget {
    fn attempt(&mut self, policy: Policy, now: i64, accepted: bool) -> Result<(), Denied> {
        if now < self.last_seen {
            return Err(Denied);
        }
        if now < self.locked_until {
            self.last_seen = now;
            return Err(Denied);
        }
        if accepted {
            *self = Self {
                last_seen: now,
                ..Self::default()
            };
            return Ok(());
        }
        let failures = self
            .failures
            .checked_add(1)
            .ok_or(Denied)?
            .min(policy.failure_limit);
        let delay = if failures < policy.failure_limit {
            0
        } else if self.delay == 0 {
            policy.initial_lock_secs
        } else {
            self.delay
                .checked_mul(2)
                .ok_or(Denied)?
                .min(policy.max_lock_secs)
        };
        *self = Self {
            last_seen: now,
            failures,
            delay,
            locked_until: now.checked_add(delay).ok_or(Denied)?,
        };
        Err(Denied)
    }
}

type Digest = CtOutput<Sha256>;

fn digest(bytes: &[u8]) -> Result<Digest, Denied> {
    let raw: [u8; 32] = bytes.try_into().map_err(|_| Denied)?;
    let value = Digest::new(raw.into());
    if value == Digest::new([0; 32].into()) {
        return Err(Denied);
    }
    Ok(value)
}

struct Slot {
    digest: Digest,
    spent: Choice,
}

fn load_slots(hashes: &[&[u8]]) -> Result<Vec<Slot>, Denied> {
    if !(1..=MAX_CODES).contains(&hashes.len()) {
        return Err(Denied);
    }
    let mut slots: Vec<Slot> = Vec::new();
    slots.try_reserve_exact(hashes.len()).map_err(|_| Denied)?;
    let mut duplicate = Choice::from(0);
    for hash in hashes {
        let value = digest(hash)?;
        for slot in &slots {
            duplicate |= slot.digest.ct_eq(&value);
        }
        slots.push(Slot {
            digest: value,
            spent: Choice::from(0),
        });
    }
    if bool::from(duplicate) {
        return Err(Denied);
    }
    Ok(slots)
}

struct Account {
    binding: Binding,
    // Empty is a tombstone. Retain the generation and rate budget on revoke.
    slots: Vec<Slot>,
    budget: Budget,
}

struct Matches {
    hits: [Choice; MAX_CODES],
    found: Choice,
    replay: Choice,
}

impl Account {
    fn scan(&self, candidate: &Digest) -> Matches {
        let mut matches = Matches {
            hits: [Choice::from(0); MAX_CODES],
            found: Choice::from(0),
            replay: Choice::from(0),
        };
        // Include spent slots and continue after every hit. No secret index
        // or conditional access to the spent flags, including when marking.
        for (slot, hit) in self.slots.iter().zip(&mut matches.hits) {
            *hit = slot.digest.ct_eq(candidate);
            matches.found |= *hit;
            matches.replay |= *hit & slot.spent;
        }
        matches
    }

    fn spend(&mut self, matches: Matches) {
        for (slot, hit) in self.slots.iter_mut().zip(matches.hits) {
            slot.spent |= hit;
        }
    }
}

pub struct BackupCodeConsumeGuard {
    tenant_id: i64,
    policy: Policy,
    accounts: HashMap<ActorId, Account>,
}

impl BackupCodeConsumeGuard {
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, Denied> {
        if tenant_id <= 0
            || !(1..=MAX_USERS_PER_TENANT).contains(&policy.max_users)
            || !(1..=MAX_FAILURES).contains(&policy.failure_limit)
            || !(1..=MAX_LOCK_SECS).contains(&policy.max_lock_secs)
            || !(1..=policy.max_lock_secs).contains(&policy.initial_lock_secs)
        {
            return Err(Denied);
        }
        Ok(Self {
            tenant_id,
            policy,
            accounts: HashMap::new(),
        })
    }

    fn validate(&self, binding: Binding) -> Result<(), Denied> {
        if binding.tenant_id != self.tenant_id
            || binding.generation.0 == 0
            || binding.batch_id == [0; 16]
        {
            return Err(Denied);
        }
        Ok(())
    }

    fn current(&mut self, binding: Binding) -> Result<&mut Account, Denied> {
        self.validate(binding)?;
        self.accounts
            .get_mut(&binding.user_id)
            .filter(|account| account.binding == binding && !account.slots.is_empty())
            .ok_or(Denied)
    }

    /// Observe initial issuance or committed regeneration. Only trusted
    /// authority may advance the generation. Never refresh an existing batch
    /// from a snapshot, which could resurrect spent slots. A failed load
    /// leaves that generation closed until a newer issuance arrives.
    pub fn observe_batch(&mut self, binding: Binding, hashes: &[&[u8]]) -> Result<(), Denied> {
        self.validate(binding)?;
        let account = if let Some(account) = self.accounts.get_mut(&binding.user_id) {
            if binding.generation <= account.binding.generation {
                return Err(Denied);
            }
            // Supersession is final even if the replacement cannot be loaded.
            let reused = binding.batch_id == account.binding.batch_id;
            account.binding = binding;
            account.slots.clear();
            if reused {
                return Err(Denied);
            }
            account
        } else {
            if self.accounts.len() >= self.policy.max_users {
                return Err(Denied);
            }
            self.accounts.try_reserve(1).map_err(|_| Denied)?;
            self.accounts.entry(binding.user_id).or_insert(Account {
                binding,
                slots: Vec::new(),
                budget: Budget::default(),
            })
        };
        account.slots = load_slots(hashes)?;
        Ok(())
    }

    /// Committed revocation and spend evidence are independent of the clock,
    /// actor eligibility and current lockout.
    pub fn revoke(&mut self, binding: Binding) -> Result<(), Denied> {
        self.current(binding)?.slots.clear();
        Ok(())
    }

    pub fn observe_consumed(&mut self, binding: Binding, hash: &[u8]) -> Result<(), Denied> {
        let account = self.current(binding)?;
        let matches = account.scan(&digest(hash)?);
        if !bool::from(matches.found) {
            return Err(Denied);
        }
        account.spend(matches);
        Ok(())
    }

    /// Use trusted monotonic seconds per owner. Malformed guesses, misses and
    /// replays share the same failure budget. Locked retries never prolong it.
    pub fn consume(
        &mut self,
        actor: PendingActor,
        binding: Binding,
        presented: &[u8],
        now: i64,
    ) -> Result<(), Denied> {
        actor.require_direct_user(binding)?;
        let policy = self.policy;
        // Preflight before lookup, but apply the result only after resolving
        // the batch and spent fences. A bad clock cannot change either.
        let valid_time = now >= 0 && now.checked_add(policy.max_lock_secs).is_some();
        let account = self.current(binding)?;
        // A zero dummy cannot match any admitted slot.
        let candidate = digest(presented).unwrap_or_else(|_| Digest::new([0; 32].into()));
        let matches = account.scan(&candidate);
        let fresh = bool::from(matches.found & !matches.replay);
        if !valid_time {
            return Err(Denied);
        }
        account.budget.attempt(policy, now, fresh)?;
        account.spend(matches);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        max_users: 2,
        failure_limit: 2,
        initial_lock_secs: 3,
        max_lock_secs: 10,
    };
    const FIRST: &[u8] = &[1; 32];
    const SECOND: &[u8] = &[2; 32];
    const MISS: &[u8] = &[3; 32];

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            user_id: ActorId::new(7).unwrap(),
            generation: Generation(1),
            batch_id: [1; 16],
        }
    }

    fn actor(owner: Binding) -> PendingActor {
        PendingActor {
            tenant_id: owner.tenant_id,
            user_id: owner.user_id,
            origin: Origin::DirectUser,
        }
    }

    fn setup() -> (BackupCodeConsumeGuard, Binding, PendingActor) {
        let b = binding();
        let mut guard = BackupCodeConsumeGuard::new(b.tenant_id, POLICY).unwrap();
        guard.observe_batch(b, &[FIRST, SECOND]).unwrap();
        (guard, b, actor(b))
    }

    #[test]
    fn invalid_policy_is_never_adjusted() {
        for tenant in [0, -1] {
            assert!(BackupCodeConsumeGuard::new(tenant, POLICY).is_err());
        }
        for policy in [
            Policy {
                max_users: 0,
                ..POLICY
            },
            Policy {
                max_users: MAX_USERS_PER_TENANT + 1,
                ..POLICY
            },
            Policy {
                failure_limit: 0,
                ..POLICY
            },
            Policy {
                failure_limit: MAX_FAILURES + 1,
                ..POLICY
            },
            Policy {
                initial_lock_secs: 0,
                ..POLICY
            },
            Policy {
                max_lock_secs: 2,
                ..POLICY
            },
            Policy {
                max_lock_secs: MAX_LOCK_SECS + 1,
                ..POLICY
            },
        ] {
            assert!(BackupCodeConsumeGuard::new(1, policy).is_err());
        }
    }

    #[test]
    fn malformed_or_ambiguous_inventory_never_admits_a_partial_batch() {
        let b = binding();
        for hashes in [
            &[] as &[&[u8]],
            &[FIRST, &[]],
            &[FIRST, &[0; 32]],
            &[FIRST, &[2; 31]],
            &[FIRST, &[2; 33]],
            &[FIRST, SECOND, FIRST],
            &[FIRST; MAX_CODES + 1],
        ] {
            let mut guard = BackupCodeConsumeGuard::new(1, POLICY).unwrap();
            assert_eq!(guard.observe_batch(b, hashes), Err(Denied));
            assert_eq!(guard.observe_batch(b, &[FIRST]), Err(Denied));
            assert_eq!(guard.consume(actor(b), b, FIRST, 0), Err(Denied));
        }
    }

    #[test]
    fn invalid_issuance_cannot_reserve_or_supersede_a_bucket() {
        let b = binding();
        let mut guard = BackupCodeConsumeGuard::new(1, POLICY).unwrap();
        let invalid = [
            Binding { tenant_id: 2, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(2),
                batch_id: [0; 16],
                ..b
            },
        ];
        for wrong in invalid {
            assert_eq!(guard.observe_batch(wrong, &[FIRST]), Err(Denied));
        }
        assert!(guard.accounts.is_empty());
        guard.observe_batch(b, &[FIRST]).unwrap();
        for wrong in invalid {
            assert_eq!(guard.observe_batch(wrong, &[SECOND]), Err(Denied));
        }
        assert_eq!(guard.consume(actor(b), b, FIRST, 0), Ok(()));
    }

    #[test]
    fn direct_pending_owner_and_all_four_binding_fields_are_required() {
        let (mut guard, b, owner) = setup();
        for other in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: 2, ..b },
            Binding {
                user_id: ActorId::new(8).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(2),
                ..b
            },
            Binding {
                batch_id: [0; 16],
                ..b
            },
            Binding {
                batch_id: [2; 16],
                ..b
            },
        ] {
            assert_eq!(guard.consume(actor(other), other, FIRST, 100), Err(Denied));
            assert_eq!(guard.revoke(other), Err(Denied));
            assert_eq!(guard.observe_consumed(other, FIRST), Err(Denied));
            if b.user_id != other.user_id || b.tenant_id != other.tenant_id {
                assert_eq!(guard.consume(actor(other), b, FIRST, 100), Err(Denied));
            }
        }
        for origin in [Origin::Guest, Origin::Impersonation, Origin::Agent] {
            let denied = PendingActor { origin, ..owner };
            assert_eq!(guard.consume(denied, b, FIRST, 100), Err(Denied));
        }
        assert_eq!(guard.consume(owner, b, FIRST, 0), Ok(()));
    }

    #[test]
    fn every_position_is_single_use_and_spent_slots_stay_in_the_scan() {
        let b = binding();
        let mut guard = BackupCodeConsumeGuard::new(1, POLICY).unwrap();
        let hashes = std::array::from_fn::<_, MAX_CODES, _>(|i| [i as u8 + 1; 32]);
        let refs = hashes.each_ref().map(|value| value.as_slice());
        guard.observe_batch(b, &refs).unwrap();
        for hash in refs {
            assert_eq!(guard.consume(actor(b), b, hash, 0), Ok(()));
            assert_eq!(guard.consume(actor(b), b, hash, 0), Err(Denied));
            assert_eq!(guard.observe_batch(b, &refs), Err(Denied));
        }
        let account = guard.current(b).unwrap();
        assert_eq!(account.slots.len(), MAX_CODES);
        assert!(account.slots.iter().all(|slot| bool::from(slot.spent)));
    }

    #[test]
    fn scan_collects_late_replay_evidence_even_after_a_fresh_hit() {
        let (mut guard, b, owner) = setup();
        // An intentionally inconsistent internal fixture detects early exit.
        let last = guard.current(b).unwrap().slots.last_mut().unwrap();
        last.digest = digest(FIRST).unwrap();
        last.spent = Choice::from(1);
        assert_eq!(guard.consume(owner, b, FIRST, 0), Err(Denied));
        guard.observe_consumed(b, FIRST).unwrap();
        let slots = &guard.current(b).unwrap().slots;
        assert!(slots.iter().all(|slot| bool::from(slot.spent)));
    }

    #[test]
    fn malformed_guesses_and_replays_charge_the_same_budget() {
        for bad in [&[] as &[u8], &[0; 32], &[1; 31], &[1; 33], MISS] {
            let (mut guard, b, owner) = setup();
            guard.consume(owner, b, FIRST, 0).unwrap();
            assert_eq!(guard.consume(owner, b, bad, 1), Err(Denied));
            assert_eq!(guard.consume(owner, b, FIRST, 1), Err(Denied));
            assert_eq!(guard.consume(owner, b, SECOND, 3), Err(Denied));
            assert_eq!(guard.consume(owner, b, SECOND, 4), Ok(()));
        }
    }

    #[test]
    fn lock_doubles_to_non_power_of_two_cap_and_resets_only_on_success() {
        let (mut guard, b, owner) = setup();
        assert_eq!(guard.consume(owner, b, MISS, 0), Err(Denied));
        for (start, end) in [(0, 3), (3, 9), (9, 19), (19, 29)] {
            assert_eq!(guard.consume(owner, b, MISS, start), Err(Denied));
            assert_eq!(guard.consume(owner, b, FIRST, end - 1), Err(Denied));
        }
        assert_eq!(guard.consume(owner, b, FIRST, 29), Ok(()));
        assert_eq!(guard.consume(owner, b, MISS, 29), Err(Denied));
        assert_eq!(guard.consume(owner, b, SECOND, 29), Ok(()));
    }

    #[test]
    fn invalid_time_cannot_spend_or_change_the_budget() {
        let (mut guard, b, owner) = setup();
        assert_eq!(guard.consume(owner, b, MISS, 8), Err(Denied));
        let last_safe = i64::MAX - POLICY.max_lock_secs;
        for now in [i64::MIN, -1, 7, last_safe + 1, i64::MAX] {
            assert_eq!(guard.consume(owner, b, FIRST, now), Err(Denied));
            assert_eq!(guard.consume(owner, b, MISS, now), Err(Denied));
        }
        assert_eq!(guard.consume(owner, b, FIRST, 8), Ok(()));
        assert_eq!(guard.consume(owner, b, SECOND, 7), Err(Denied));
        assert_eq!(guard.consume(owner, b, SECOND, last_safe), Ok(()));
    }

    #[test]
    fn committed_spend_and_revoke_latch_during_lockout() {
        let (mut guard, b, owner) = setup();
        for _ in 0..POLICY.failure_limit {
            assert_eq!(guard.consume(owner, b, MISS, 10), Err(Denied));
        }
        guard.observe_consumed(b, FIRST).unwrap();
        guard.observe_consumed(b, FIRST).unwrap();
        for now in [-1, i64::MAX, 13] {
            assert_eq!(guard.consume(owner, b, FIRST, now), Err(Denied));
        }
        assert_eq!(guard.current(b).unwrap().budget.locked_until, 19);
        guard.revoke(b).unwrap();
        assert_eq!(guard.observe_batch(b, &[SECOND]), Err(Denied));
        for now in [-1, i64::MAX, 19] {
            assert_eq!(guard.consume(owner, b, SECOND, now), Err(Denied));
        }
    }

    #[test]
    fn regeneration_preserves_lock_and_rejects_stale_and_foreign_events() {
        let (mut guard, b, owner) = setup();
        for _ in 0..POLICY.failure_limit {
            assert_eq!(guard.consume(owner, b, MISS, 10), Err(Denied));
        }
        let next = Binding {
            generation: Generation(2),
            batch_id: [2; 16],
            ..b
        };
        guard.observe_batch(next, &[MISS]).unwrap();
        assert_eq!(guard.consume(owner, next, MISS, 12), Err(Denied));
        assert_eq!(guard.observe_batch(b, &[FIRST]), Err(Denied));
        assert_eq!(guard.observe_consumed(b, MISS), Err(Denied));
        assert_eq!(guard.revoke(b), Err(Denied));
        for now in [-1, i64::MAX, 13] {
            assert_eq!(guard.consume(owner, b, FIRST, now), Err(Denied));
        }
        assert_eq!(guard.consume(owner, next, MISS, 13), Ok(()));
    }

    #[test]
    fn failed_replacement_still_supersedes_and_cannot_roll_back_or_wrap() {
        for batch_id in [[1; 16], [2; 16]] {
            let (mut guard, b, owner) = setup();
            let next = Binding {
                generation: Generation(u64::MAX),
                batch_id,
                ..b
            };
            let hash = if batch_id == b.batch_id { MISS } else { &[] };
            assert_eq!(guard.observe_batch(next, &[hash]), Err(Denied));
            assert_eq!(guard.observe_batch(next, &[MISS]), Err(Denied));
            assert_eq!(guard.observe_batch(b, &[FIRST]), Err(Denied));
            assert_eq!(guard.consume(owner, b, FIRST, 0), Err(Denied));
            assert_eq!(guard.consume(owner, next, MISS, 0), Err(Denied));
        }
    }

    #[test]
    fn capacity_never_evicts_revocations_or_shares_another_owners_lock() {
        let (mut guard, b, owner) = setup();
        let second = Binding {
            user_id: ActorId::new(8).unwrap(),
            ..b
        };
        let third = Binding {
            user_id: ActorId::new(9).unwrap(),
            ..b
        };
        guard.observe_batch(second, &[FIRST]).unwrap();
        for _ in 0..POLICY.failure_limit {
            assert_eq!(guard.consume(owner, b, MISS, 10), Err(Denied));
        }
        assert_eq!(guard.consume(actor(second), second, FIRST, 0), Ok(()));
        guard.revoke(b).unwrap();
        assert_eq!(guard.observe_batch(third, &[MISS]), Err(Denied));
        assert_eq!(guard.observe_batch(b, &[FIRST]), Err(Denied));
        let other = Binding { tenant_id: 2, ..b };
        let mut independent = BackupCodeConsumeGuard::new(2, POLICY).unwrap();
        independent.observe_batch(other, &[FIRST]).unwrap();
        assert_eq!(independent.consume(actor(other), other, FIRST, 0), Ok(()));
    }
}
