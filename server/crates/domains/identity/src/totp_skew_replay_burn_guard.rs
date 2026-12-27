//! Process-local RFC 6238 claims. Serialize one guard per tenant under the
//! identity fence. Only the presented code comes from the request. Load
//! enrollments and live evidence from the server, including any durable burn.
//! Persist claims, failures and terminal observations even on denial. Restore
//! authoritative state before serving retries or after losing this guard.
//! The identity cycle still owns cross-process serialization and session policy.
#![forbid(unsafe_code)]

pub use crate::totp_seed_provision_guard::{Algorithm, Profile, MAX_USERS_PER_TENANT};
use ring::hmac;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::HashMap;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};

const PERIOD: u16 = 30;
const MAX_SKEW_STEPS: u8 = 1;
const MAX_ATTEMPTS: u8 = 5;
const MAX_COOLDOWN: i64 = 86_400;

type Pin = CtOutput<Sha256>;

/// Internal only. Map every denial to the same response at the boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidClock,
    Forbidden,
    Compromised,
    Revoked,
    Locked,
    InvalidCode,
    AtCapacity,
    Unavailable,
}

#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
    seed_digest: Pin,
}

impl Binding {
    /// Pin the authoritative SHA-256 of the decoded seed.
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        generation: Generation,
        seed_digest: [u8; 32],
    ) -> Result<Self, Denial> {
        let seed_digest = Pin::new(seed_digest.into());
        if tenant_id <= 0 || generation == Generation(0) || seed_digest == Pin::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            generation,
            seed_digest,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_skew_steps: u8,
    pub max_attempts: u8,
    pub cooldown_seconds: i64,
}

impl Policy {
    pub fn standard(tenant_id: i64) -> Self {
        Self {
            tenant_id,
            max_skew_steps: MAX_SKEW_STEPS,
            max_attempts: MAX_ATTEMPTS,
            cooldown_seconds: 900,
        }
    }

    fn validate(self) -> Result<(), Denial> {
        if self.tenant_id <= 0
            || self.max_skew_steps > MAX_SKEW_STEPS
            || !(1..=MAX_ATTEMPTS).contains(&self.max_attempts)
            || !(1..=MAX_COOLDOWN).contains(&self.cooldown_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn validate_for(self, ceiling: Self) -> Result<(), Denial> {
        self.validate()?;
        if self.tenant_id != ceiling.tenant_id
            || self.max_skew_steps > ceiling.max_skew_steps
            || self.max_attempts > ceiling.max_attempts
            || self.cooldown_seconds < ceiling.cooldown_seconds
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub enabled: bool,
    pub revoked: bool,
    pub compromised: bool,
    /// None means no durable claim. Never substitute None for a failed read.
    pub last_used_step: Option<u64>,
    /// Supply None when policy is unavailable, so terminal evidence still wins.
    pub policy: Option<Policy>,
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

struct Slot {
    binding: Binding,
    key: Result<hmac::Key, Denial>,
    width: usize,
    held_floor: Option<u64>,
    last_now: i64,
    failures: u8,
    locked_until: i64,
}

pub struct Guard {
    ceiling: Policy,
    capacity: usize,
    // Only trusted enrollment allocates. Guesses and cooldowns use fixed
    // fields in the existing slot, so expiry never evicts a replay fence.
    slots: HashMap<ActorId, Slot>,
}

impl Guard {
    /// The tenant ceiling fixes maximum skew and attempts and minimum cooldown.
    pub fn new(ceiling: Policy, capacity: usize) -> Result<Self, Denial> {
        ceiling.validate()?;
        if !(1..=MAX_USERS_PER_TENANT).contains(&capacity) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            ceiling,
            capacity,
            slots: HashMap::new(),
        })
    }

    /// Install a trusted enrollment, never on a verification request. Rotation
    /// requires a newer generation and a fresh seed. Reuse the owner's slot.
    pub fn enroll(
        &mut self,
        binding: Binding,
        profile: Profile,
        seed: &[u8],
        last_used_step: Option<u64>,
    ) -> Result<(), Denial> {
        if binding.tenant_id != self.ceiling.tenant_id || !(20..=64).contains(&seed.len()) {
            return Err(Denial::InvalidBinding);
        }
        if !matches!(profile.digits, 6 | 8) || profile.period_secs != PERIOD {
            return Err(Denial::InvalidPolicy);
        }
        // Even a prior window with maximum skew must fit the Unix clock.
        let latest = latest_step(step_at(i64::MAX)?)?;
        if last_used_step.is_some_and(|step| step > latest) {
            return Err(Denial::InvalidBinding);
        }
        let first = seed.first().ok_or(Denial::InvalidBinding)?;
        let variation = seed.iter().fold(0u8, |acc, byte| acc | (byte ^ first));
        if bool::from(
            variation.ct_eq(&0) | !Pin::new(Sha256::digest(seed)).ct_eq(&binding.seed_digest),
        ) {
            return Err(Denial::InvalidBinding);
        }
        if let Some(old) = self.slots.get(&binding.user_id) {
            if binding.generation <= old.binding.generation
                || binding.seed_digest == old.binding.seed_digest
            {
                return Err(Denial::InvalidBinding);
            }
        } else {
            if self.slots.len() >= self.capacity {
                return Err(Denial::AtCapacity);
            }
            self.slots.try_reserve(1).map_err(|_| Denial::Unavailable)?;
        }
        let algorithm = match profile.algorithm {
            Algorithm::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Algorithm::Sha256 => hmac::HMAC_SHA256,
            Algorithm::Sha512 => hmac::HMAC_SHA512,
        };
        self.slots.insert(
            binding.user_id,
            Slot {
                binding,
                key: Ok(hmac::Key::new(algorithm, seed)),
                width: usize::from(profile.digits),
                held_floor: last_used_step,
                last_now: 0,
                failures: 0,
                locked_until: 0,
            },
        );
        Ok(())
    }

    /// Clockless terminal notification. Drop the key even when the account is
    /// disabled. Compromise also supersedes a previously observed revocation.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding.tenant_id != self.ceiling.tenant_id {
            return Err(Denial::InvalidBinding);
        }
        let slot = self
            .slots
            .get_mut(&live.binding.user_id)
            .filter(|s| &s.binding == live.binding)
            .ok_or(Denial::InvalidBinding)?;
        if live.compromised {
            slot.key = Err(Denial::Compromised);
        } else if live.revoked && slot.key.is_ok() {
            slot.key = Err(Denial::Revoked);
        }
        slot.key.as_ref().map_err(|reason| *reason)?;
        if !live.enabled {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Verify and burn atomically. Use trusted Unix seconds. Return the step
    /// to commit under the same owner lock before releasing any credentials.
    pub fn verify(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        now: i64,
        code: &str,
    ) -> Result<u64, Denial> {
        self.verify_for(user.into(), live, now, code)
    }

    fn verify_for(
        &mut self,
        actor: Actor,
        live: Live<'_>,
        now: i64,
        code: &str,
    ) -> Result<u64, Denial> {
        self.observe(live)?;
        actor.require_direct_user(live.binding)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate_for(self.ceiling)?;
        let current = step_at(now)?;
        let deadline = now
            .checked_add(policy.cooldown_seconds)
            .filter(|until| *until < i64::MAX)
            .ok_or(Denial::InvalidClock)?;
        let slot = self
            .slots
            .get_mut(&actor.user_id)
            .ok_or(Denial::InvalidBinding)?;
        if now < slot.last_now {
            return Err(Denial::InvalidClock);
        }
        // A prior, wider window may already have burned the next step.
        let floor = slot.held_floor.max(live.last_used_step);
        let latest = latest_step(current)?;
        if floor.is_some_and(|step| step > latest) {
            return Err(Denial::InvalidClock);
        }
        let skew = u64::from(policy.max_skew_steps);
        let last = current.checked_add(skew).ok_or(Denial::InvalidClock)?;
        // Step zero has no predecessor.
        let window = current.saturating_sub(skew)..=last;

        slot.last_now = now;
        slot.held_floor = floor;
        if now < slot.locked_until {
            return Err(Denial::Locked);
        }
        // Tightening the limit cannot grant one extra guess.
        if slot.failures >= policy.max_attempts {
            slot.lock_until(deadline);
            return Err(Denial::Locked);
        }
        slot.locked_until = 0;
        if let Some(step) = slot.matching_step(window, code.as_bytes())? {
            slot.held_floor = Some(step);
            slot.failures = 0;
            return Ok(step);
        }
        slot.failures = slot.failures.checked_add(1).ok_or(Denial::Unavailable)?;
        if slot.failures >= policy.max_attempts {
            slot.lock_until(deadline);
        }
        Err(Denial::InvalidCode)
    }
}

impl Slot {
    fn lock_until(&mut self, deadline: i64) {
        self.locked_until = deadline;
        self.failures = 0;
    }

    fn matching_step(
        &self,
        window: std::ops::RangeInclusive<u64>,
        code: &[u8],
    ) -> Result<Option<u64>, Denial> {
        if code.len() != self.width {
            return Ok(None);
        }
        let key = self.key.as_ref().map_err(|reason| *reason)?;
        let presented = Pin::new(Sha256::digest(code));
        let zero = Pin::new([0; 32].into());
        let mut invalid = presented.ct_eq(&zero);
        let mut found = Choice::from(0);
        let mut matched = 0u64;
        // Scan even spent steps. Burn the highest match, but never let a
        // collision with an already spent code authenticate a later step.
        for step in window {
            let expected = code_digest(key, step, self.width)?;
            let hit = expected.ct_eq(&presented);
            let fresh = self
                .held_floor
                .map_or(Choice::from(1), |used| step.ct_gt(&used));
            invalid |= expected.ct_eq(&zero) | (hit & !fresh);
            matched = u64::conditional_select(&matched, &step, hit);
            found |= hit;
        }
        Ok(bool::from(found & !invalid).then_some(matched))
    }
}

fn step_at(now: i64) -> Result<u64, Denial> {
    Ok(u64::try_from(now).map_err(|_| Denial::InvalidClock)? / u64::from(PERIOD))
}

fn latest_step(current: u64) -> Result<u64, Denial> {
    current
        .checked_add(u64::from(MAX_SKEW_STEPS))
        .ok_or(Denial::InvalidClock)
}

fn code_digest(key: &hmac::Key, step: u64, width: usize) -> Result<Pin, Denial> {
    let tag = hmac::sign(key, &step.to_be_bytes());
    let mac = tag.as_ref();
    if bool::from(mac.iter().fold(0u8, |acc, byte| acc | byte).ct_eq(&0)) {
        return Err(Denial::InvalidBinding);
    }
    let offset = mac.last().ok_or(Denial::InvalidBinding)? & 0x0f;
    // RFC 4226 dynamic truncation with no secret-indexed read.
    let mut value = 0u32;
    for (index, bytes) in (0u8..16).zip(mac.array_windows::<4>()) {
        let word = u32::from_be_bytes(*bytes) & 0x7fff_ffff;
        value = u32::conditional_select(&value, &word, index.ct_eq(&offset));
    }
    let mut buffer = [0u8; 8];
    let digits = buffer.get_mut(..width).ok_or(Denial::InvalidBinding)?;
    for digit in digits.iter_mut().rev() {
        let remainder = u8::try_from(value % 10).map_err(|_| Denial::InvalidBinding)?;
        *digit = b'0'.checked_add(remainder).ok_or(Denial::InvalidBinding)?;
        value /= 10;
    }
    Ok(Pin::new(Sha256::digest(digits)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    // Public RFC 6238 Appendix B inputs.
    const SEED: &[u8] = b"12345678901234567890";
    const SECOND: &[u8] = b"12345678901234567890123456789012";
    const PROFILE: Profile = Profile {
        algorithm: Algorithm::Sha1,
        digits: 6,
        period_secs: 30,
    };

    fn binding(id: i64, generation: u64, seed: &[u8]) -> Binding {
        Binding::new(
            1,
            ActorId::new(id).unwrap(),
            Generation(generation),
            Sha256::digest(seed).into(),
        )
        .unwrap()
    }

    fn actor(b: &Binding) -> Actor {
        Actor {
            domain_id: Some(b.tenant_id),
            user_id: b.user_id,
            generation: b.generation,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn live(b: &Binding) -> Live<'_> {
        Live {
            binding: b,
            enabled: true,
            revoked: false,
            compromised: false,
            last_used_step: None,
            policy: Some(Policy::standard(1)),
        }
    }

    fn enrolled(b: &Binding, ceiling: Policy) -> Guard {
        let mut g = Guard::new(ceiling, 2).unwrap();
        g.enroll(b.clone(), PROFILE, SEED, None).unwrap();
        g
    }

    #[test]
    fn rfc6238_vectors_include_leading_zeros_and_large_timestamps() {
        for (algorithm, seed, codes) in [
            (Algorithm::Sha1, SEED, ["94287082", "07081804", "65353130"]),
            (
                Algorithm::Sha256,
                SECOND,
                ["46119246", "68084774", "77737706"],
            ),
            (
                Algorithm::Sha512,
                b"1234567890123456789012345678901234567890123456789012345678901234".as_slice(),
                ["90693936", "25091201", "47863826"],
            ),
        ] {
            let b = binding(2, 3, seed);
            let mut g = Guard::new(Policy::standard(1), 1).unwrap();
            g.enroll(
                b.clone(),
                Profile {
                    algorithm,
                    digits: 8,
                    ..PROFILE
                },
                seed,
                None,
            )
            .unwrap();
            for (now, code) in [59, 1_111_111_109, 20_000_000_000].into_iter().zip(codes) {
                assert_eq!(
                    g.verify_for(actor(&b), live(&b), now, code),
                    Ok((now / 30) as u64)
                );
            }
        }
    }

    #[test]
    fn future_match_burns_every_earlier_step_even_when_the_window_moves() {
        let b = binding(2, 3, SEED);
        let mut g = enrolled(&b, Policy::standard(1));
        let verify = |g: &mut Guard, now, code: &str| g.verify_for(actor(&b), live(&b), now, code);
        assert_eq!(verify(&mut g, 0, "359152"), Err(InvalidCode));
        assert_eq!(verify(&mut g, 0, "755224"), Ok(0));
        assert_eq!(verify(&mut g, 29, "287082"), Ok(1));
        for (now, spent) in [
            (29, "287082"),
            (30, "755224"),
            (30, "287082"),
            (60, "287082"),
        ] {
            assert_eq!(verify(&mut g, now, spent), Err(InvalidCode));
        }
        assert_eq!(verify(&mut g, 60, "359152"), Ok(2));
        assert_eq!(g.slots[&b.user_id].failures, 0);

        let mut lagged = enrolled(&b, Policy::standard(1));
        assert_eq!(verify(&mut lagged, 60, "755224"), Err(InvalidCode));
        assert_eq!(verify(&mut lagged, 60, "287082"), Ok(1));
    }

    #[test]
    fn durable_claims_only_advance_even_on_a_failed_attempt() {
        let b = binding(2, 3, SEED);
        let mut g = Guard::new(Policy::standard(1), 1).unwrap();
        g.enroll(b.clone(), PROFILE, SEED, Some(0)).unwrap();
        let a = actor(&b);
        let mut l = live(&b);
        assert_eq!(g.verify_for(a, l, 30, "755224"), Err(InvalidCode));
        l.last_used_step = Some(2);
        assert_eq!(g.verify_for(a, l, 30, "287082"), Err(InvalidCode));
        l.last_used_step = Some(0);
        assert_eq!(g.verify_for(a, l, 60, "359152"), Err(InvalidCode));
        assert_eq!(g.verify_for(a, l, 60, "969429"), Ok(3));
    }

    #[test]
    fn invalid_enrollment_never_claims_a_slot() {
        let b = binding(2, 3, SEED);
        for (tenant, generation, digest) in [
            (0, 3, [1; 32]),
            (-1, 3, [1; 32]),
            (1, 0, [1; 32]),
            (1, 3, [0; 32]),
        ] {
            assert_eq!(
                Binding::new(tenant, b.user_id, Generation(generation), digest).err(),
                Some(InvalidBinding)
            );
        }
        for capacity in [0, MAX_USERS_PER_TENANT + 1] {
            assert_eq!(
                Guard::new(Policy::standard(1), capacity).err(),
                Some(InvalidPolicy)
            );
        }
        let mut g = Guard::new(Policy::standard(1), 1).unwrap();
        assert_eq!(
            g.enroll(b.clone(), PROFILE, SEED, Some(u64::MAX)),
            Err(InvalidBinding)
        );
        for seed in [&[1; 19][..], &[0; 20], &[7; 64], &[1; 65]] {
            assert_eq!(
                g.enroll(binding(2, 3, seed), PROFILE, seed, None),
                Err(InvalidBinding)
            );
        }
        assert_eq!(
            g.enroll(b.clone(), PROFILE, SECOND, None),
            Err(InvalidBinding)
        );
        for profile in [
            Profile {
                digits: 7,
                ..PROFILE
            },
            Profile {
                period_secs: 60,
                ..PROFILE
            },
        ] {
            assert_eq!(g.enroll(b.clone(), profile, SEED, None), Err(InvalidPolicy));
        }
        assert!(g.slots.is_empty());
    }

    #[test]
    fn bad_policy_or_clock_cannot_move_either_floor_or_spend_attempts() {
        let b = binding(2, 3, SEED);
        let a = actor(&b);
        let p = Policy::standard(1);
        let mut g = enrolled(&b, p);
        let l = live(&b);
        assert_eq!(g.verify_for(a, l, 30, "755224"), Ok(0));
        assert_eq!(g.verify_for(a, l, 31, "bad"), Err(InvalidCode));
        let advanced = Live {
            last_used_step: Some(1),
            ..l
        };
        for bad in [
            Policy {
                max_skew_steps: 2,
                ..p
            },
            Policy {
                max_skew_steps: u8::MAX,
                ..p
            },
            Policy {
                max_attempts: 0,
                ..p
            },
            Policy {
                max_attempts: 6,
                ..p
            },
            Policy {
                cooldown_seconds: -1,
                ..p
            },
            Policy {
                cooldown_seconds: 0,
                ..p
            },
            Policy {
                cooldown_seconds: 86_401,
                ..p
            },
        ] {
            assert_eq!(Guard::new(bad, 1).err(), Some(InvalidPolicy));
            let invalid = Live {
                policy: Some(bad),
                ..advanced
            };
            assert_eq!(g.verify_for(a, invalid, 100, "287082"), Err(InvalidPolicy));
        }
        for policy in [
            None,
            Some(Policy::standard(2)),
            Some(Policy {
                cooldown_seconds: 899,
                ..p
            }),
        ] {
            assert_eq!(
                g.verify_for(a, Live { policy, ..advanced }, 100, ""),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 30, i64::MAX - 900, i64::MAX - 899, i64::MAX] {
            assert_eq!(g.verify_for(a, advanced, now, "287082"), Err(InvalidClock));
        }
        let impossible = Live {
            last_used_step: Some(u64::MAX),
            ..l
        };
        assert_eq!(g.verify_for(a, impossible, 100, ""), Err(InvalidClock));
        let s = &g.slots[&b.user_id];
        assert_eq!(
            (s.last_now, s.held_floor, s.failures, s.locked_until),
            (31, Some(0), 1, 0)
        );
        assert_eq!(g.verify_for(a, l, 31, "287082"), Ok(1));
    }

    #[test]
    fn tenant_ceiling_cannot_be_relaxed_by_live_policy() {
        let b = binding(2, 3, SEED);
        let p = Policy {
            max_skew_steps: 0,
            max_attempts: 3,
            ..Policy::standard(1)
        };
        let mut g = enrolled(&b, p);
        let a = actor(&b);
        for wider in [
            Policy {
                max_skew_steps: 1,
                ..p
            },
            Policy {
                max_attempts: 4,
                ..p
            },
        ] {
            let l = Live {
                policy: Some(wider),
                last_used_step: Some(2),
                ..live(&b)
            };
            assert_eq!(g.verify_for(a, l, 500, "287082"), Err(InvalidPolicy));
        }
        let strict = Live {
            policy: Some(p),
            ..live(&b)
        };
        for code in ["755224", "359152"] {
            assert_eq!(g.verify_for(a, strict, 30, code), Err(InvalidCode));
        }
        assert_eq!(g.verify_for(a, strict, 30, "287082"), Ok(1));
    }

    #[test]
    fn only_direct_owners_can_affect_nonterminal_state() {
        let b = binding(2, 3, SEED);
        let a = actor(&b);
        let mut g = enrolled(&b, Policy::standard(1));
        let l = Live {
            last_used_step: Some(1),
            ..live(&b)
        };
        for other in [
            Actor {
                domain_id: None,
                ..a
            },
            Actor {
                domain_id: Some(2),
                ..a
            },
            Actor {
                user_id: ActorId::new(4).unwrap(),
                ..a
            },
            Actor {
                generation: Generation(0),
                ..a
            },
            Actor {
                generation: Generation(4),
                ..a
            },
            Actor { guest: true, ..a },
            Actor {
                impersonated: true,
                ..a
            },
            Actor { agent: true, ..a },
        ] {
            assert_eq!(g.verify_for(other, l, 60, "359152"), Err(Forbidden));
        }
        assert_eq!(
            g.verify_for(
                a,
                Live {
                    enabled: false,
                    ..l
                },
                60,
                "359152"
            ),
            Err(Forbidden)
        );
        let s = &g.slots[&b.user_id];
        assert_eq!((s.failures, s.last_now, s.held_floor), (0, 0, None));
        assert_eq!(g.verify_for(a, live(&b), 30, "287082"), Ok(1));
    }

    #[test]
    fn exact_binding_precedes_observation_and_disclosure() {
        let b = binding(2, 3, SEED);
        let mut g = enrolled(&b, Policy::standard(1));
        for other in [
            Binding {
                tenant_id: 9,
                ..b.clone()
            },
            binding(4, 3, SEED),
            binding(2, 4, SEED),
            binding(2, 3, SECOND),
        ] {
            let event = Live {
                compromised: true,
                ..live(&other)
            };
            assert_eq!(g.observe(event), Err(InvalidBinding));
            assert_eq!(g.observe(live(&b)), Ok(()));
        }
        let revoked = Live {
            revoked: true,
            ..live(&b)
        };
        assert_eq!(g.observe(revoked), Err(Revoked));
        assert_eq!(g.observe(live(&binding(2, 4, SEED))), Err(InvalidBinding));
        assert_eq!(g.observe(live(&b)), Err(Revoked));
    }

    #[test]
    fn terminal_evidence_wins_over_actor_clock_policy_and_lock() {
        let b = binding(2, 3, SEED);
        let a = actor(&b);
        let guest = Actor { guest: true, ..a };
        let l = live(&b);
        for now in [-1, 31, i64::MAX] {
            let mut g = enrolled(&b, Policy::standard(1));
            for _ in 0..5 {
                assert_eq!(g.verify_for(a, l, 30, ""), Err(InvalidCode));
            }
            let disabled = Live {
                enabled: false,
                policy: None,
                ..l
            };
            let revoked = Live {
                revoked: true,
                ..disabled
            };
            let both = Live {
                compromised: true,
                ..revoked
            };
            assert_eq!(g.verify_for(guest, revoked, now, ""), Err(Revoked));
            assert_eq!(g.verify_for(a, disabled, -1, ""), Err(Revoked));
            assert_eq!(g.verify_for(guest, both, now, ""), Err(Compromised));
            assert_eq!(g.observe(revoked), Err(Compromised));
            assert_eq!(
                g.verify_for(a, l, 1_111_111_109, "081804"),
                Err(Compromised)
            );
            assert_eq!(g.slots[&b.user_id].last_now, 30);
            let mut fresh = enrolled(&b, Policy::standard(1));
            assert_eq!(fresh.observe(both), Err(Compromised));
            assert_eq!(fresh.observe(l), Err(Compromised));
        }
    }

    #[test]
    fn cooldown_expires_once_without_clearing_burns_or_locking_peers() {
        let b = binding(2, 3, SEED);
        let peer = binding(4, 3, SECOND);
        let p = Policy {
            cooldown_seconds: 5,
            ..Policy::standard(1)
        };
        let mut g = enrolled(&b, p);
        g.enroll(
            peer.clone(),
            Profile {
                algorithm: Algorithm::Sha256,
                digits: 8,
                ..PROFILE
            },
            SECOND,
            None,
        )
        .unwrap();
        let a = actor(&b);
        let l = Live {
            policy: Some(p),
            ..live(&b)
        };
        assert_eq!(g.verify_for(a, l, 30, "287082"), Ok(1));
        for bad in ["287082", "28708", "x87082", "287083", "28708\n"] {
            assert_eq!(g.verify_for(a, l, 30, bad), Err(InvalidCode));
        }
        assert_eq!(g.verify_for(a, l, 34, "359152"), Err(Locked));
        assert_eq!(g.slots[&b.user_id].locked_until, 35);
        assert_eq!(
            g.verify_for(actor(&peer), live(&peer), 59, "46119246"),
            Ok(1)
        );
        assert_eq!(g.verify_for(a, l, 35, "287082"), Err(InvalidCode));
        assert_eq!(g.slots[&b.user_id].failures, 1);
        assert_eq!(g.verify_for(a, l, 35, "359152"), Ok(2));
        assert_eq!(g.slots[&b.user_id].locked_until, 0);
        assert_eq!(g.slots.len(), 2);
    }

    #[test]
    fn repeated_lockouts_reuse_one_slot_and_leave_a_peer_unaffected() {
        let b = binding(2, 3, SEED);
        let p = Policy {
            max_attempts: 1,
            cooldown_seconds: 1,
            ..Policy::standard(1)
        };
        let mut g = enrolled(&b, p);
        let l = Live {
            policy: Some(p),
            ..live(&b)
        };
        for now in 0..300 {
            assert_eq!(g.verify_for(actor(&b), l, now, ""), Err(InvalidCode));
            assert_eq!(g.verify_for(actor(&b), l, now, ""), Err(Locked));
        }
        assert_eq!(g.observe(Live { revoked: true, ..l }), Err(Revoked));
        let peer = binding(4, 3, SECOND);
        let profile = Profile {
            algorithm: Algorithm::Sha256,
            digits: 8,
            ..PROFILE
        };
        g.enroll(peer.clone(), profile, SECOND, None).unwrap();
        let peer_live = Live {
            policy: Some(p),
            ..live(&peer)
        };
        assert_eq!(g.verify_for(actor(&peer), peer_live, 59, "46119246"), Ok(1));
        assert_eq!(g.observe(l), Err(Revoked));
    }

    #[test]
    fn tighter_budget_applies_before_the_next_guess() {
        let b = binding(2, 3, SEED);
        let p = Policy {
            cooldown_seconds: 1,
            ..Policy::standard(1)
        };
        let mut g = enrolled(&b, p);
        let a = actor(&b);
        assert_eq!(g.verify_for(a, live(&b), 30, ""), Err(InvalidCode));
        let strict = Live {
            policy: Some(Policy {
                max_attempts: 1,
                ..p
            }),
            ..live(&b)
        };
        assert_eq!(g.verify_for(a, strict, 31, "287082"), Err(Locked));
        assert_eq!(g.verify_for(a, live(&b), 31, "287082"), Err(Locked));
        assert_eq!(g.verify_for(a, strict, 32, "287082"), Ok(1));
    }

    #[test]
    fn only_fresh_rotation_replaces_a_slot_at_capacity() {
        let b = binding(2, 3, SEED);
        let mut g = Guard::new(Policy::standard(1), 1).unwrap();
        g.enroll(b.clone(), PROFILE, SEED, None).unwrap();
        assert_eq!(
            g.observe(Live {
                compromised: true,
                ..live(&b)
            }),
            Err(Compromised)
        );
        assert_eq!(
            g.enroll(binding(4, 3, SECOND), PROFILE, SECOND, None),
            Err(AtCapacity)
        );
        for (generation, seed) in [(2, SECOND), (3, SECOND), (4, SEED)] {
            assert_eq!(
                g.enroll(binding(2, generation, seed), PROFILE, seed, None),
                Err(InvalidBinding)
            );
        }
        assert_eq!(g.observe(live(&b)), Err(Compromised));
        let next = binding(2, 4, SECOND);
        g.enroll(next.clone(), PROFILE, SECOND, None).unwrap();
        assert_eq!(g.observe(live(&b)), Err(InvalidBinding));
        assert_eq!(g.observe(live(&next)), Ok(()));
        assert_eq!(g.slots.len(), 1);
    }
}
