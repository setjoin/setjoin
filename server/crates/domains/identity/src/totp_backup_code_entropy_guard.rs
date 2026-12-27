//! Serialize one guard per owner under the identity fence. The issuer supplies
//! independent, uniform CSPRNG codes and verifies a fresh MFA proof before
//! regeneration. Only the presentation comes from the request. Never infer
//! randomness from user-chosen text or accept a caller's claimed bit count.
//!
//! Keep SHA-256 verifiers in memory only. The durable authority still owns
//! bcrypt storage, atomic claims and generation changes. Persist terminal
//! evidence and budgets even on denial. Withhold codes on uncertain commit
//! and reconcile before reuse. Never reset the guard on retry or state loss.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};

pub const MIN_ENTROPY_BITS: u16 = 64;
pub const MAX_ENTROPY_BITS: u16 = 256;
pub const MAX_CODES: usize = 10;
pub const MAX_ATTEMPTS: u8 = 5;
pub const MAX_REGENERATIONS: usize = 10;
pub const MAX_WINDOW_SECONDS: i64 = 86_400;
// Leave room for the terminating NUL in bcrypt's 72-byte input.
const MAX_CODE_BYTES: usize = 71;
const MAX_ISSUED_PER_OWNER: usize = 4096;

type Hash = CtOutput<Sha256>;

/// Internal reasons only. Give clients one uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Forbidden,
    Compromised,
    Revoked,
    InvalidPolicy,
    InvalidClock,
    GenerationExhausted,
    InvalidBatch,
    Capacity,
    RegenerationLimit,
    Locked,
    InvalidCode,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
}

impl Binding {
    pub fn new(tenant_id: i64, user_id: ActorId, generation: Generation) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            generation,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub min_entropy_bits: u16,
    pub max_attempts: u8,
    pub backoff_seconds: i64,
    pub max_regenerations: usize,
    pub regeneration_window_seconds: i64,
}

impl Policy {
    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || !(MIN_ENTROPY_BITS..=MAX_ENTROPY_BITS).contains(&self.min_entropy_bits)
            || !(1..=MAX_ATTEMPTS).contains(&self.max_attempts)
            || !(1..=MAX_REGENERATIONS).contains(&self.max_regenerations)
            || !(1..=MAX_WINDOW_SECONDS).contains(&self.backoff_seconds)
            || !(1..=MAX_WINDOW_SECONDS).contains(&self.regeneration_window_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Fresh, independent authority. Supply None for missing or malformed policy.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub enabled: bool,
    pub revoked: bool,
    pub compromised: bool,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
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
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.tenant_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
            || self.generation == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn consecutive(a: u8, b: u8) -> bool {
    a.checked_add(1) == Some(b) || matches!((a, b), (b'9', b'a' | b'0') | (b'f', b'0'))
}

// Credit three bits per uniform decimal digit or four per lowercase hex
// digit. Reserve one bit for rejection sampling. Leading zeros are significant.
fn strong(code: &[u8], floor: u16) -> bool {
    if code.len() > MAX_CODE_BYTES || !code.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return false;
    }
    let bits = if code.iter().all(u8::is_ascii_digit) {
        3
    } else {
        4
    };
    let Some(credit) = u16::try_from(code.len())
        .ok()
        .and_then(|n| n.checked_mul(bits))
    else {
        return false;
    };
    if credit <= floor {
        return false;
    }
    let distinct = b"0123456789abcdef"
        .iter()
        .filter(|b| code.contains(b))
        .count();
    let mut runs = code.chunk_by(|a, b| a == b);
    if distinct < 6 || runs.clone().count() <= code.len() / 2 || runs.any(|run| run.len() >= 4) {
        return false;
    }
    // Reject short repeated runs, cycling sequences in either direction,
    // and repeated blocks even when the final copy is truncated.
    if code.windows(6).any(|w| {
        let mut pairs = w.iter().zip(w.iter().skip(1));
        pairs.clone().all(|(&a, &b)| consecutive(a, b)) || pairs.all(|(&a, &b)| consecutive(b, a))
    }) {
        return false;
    }
    !(1..=code.len() / 2).any(|period| {
        code.iter()
            .zip(code.iter().skip(period))
            .all(|(a, b)| a == b)
    })
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: u16,
    last_now: i64,
    // Only the current suffix can authenticate. Retain older verifiers to
    // reject reissuance of any spent or superseded code.
    issued: Vec<Hash>,
    current_start: usize,
    spent: [Choice; MAX_CODES],
    attempts: u8,
    reset_at: i64,
    locked: bool,
    regeneration_expiries: Vec<i64>,
}

impl Guard {
    /// Trusted initial issuance only. Supply uniform ASCII decimal or lowercase
    /// hex codes of at most 71 bytes. The initial batch costs no regeneration.
    pub fn new(binding: Binding, policy: Policy, codes: &[&str]) -> Result<Self, Denial> {
        policy.validate(binding.tenant_id)?;
        let mut guard = Self {
            binding,
            terminal: None,
            held_floor: policy.min_entropy_bits,
            last_now: 0,
            issued: Vec::new(),
            current_start: 0,
            spent: [Choice::from(0); MAX_CODES],
            attempts: 0,
            reset_at: 0,
            locked: false,
            regeneration_expiries: Vec::new(),
        };
        guard.replace_batch(codes)?;
        Ok(guard)
    }

    fn replace_batch(&mut self, codes: &[&str]) -> Result<(), Denial> {
        if !(1..=MAX_CODES).contains(&codes.len()) {
            return Err(Denial::InvalidBatch);
        }
        let start = self.issued.len();
        if start.checked_add(codes.len()).ok_or(Denial::Capacity)? > MAX_ISSUED_PER_OWNER {
            return Err(Denial::Capacity);
        }
        let mut batch = Vec::new();
        batch
            .try_reserve_exact(codes.len())
            .map_err(|_| Denial::Capacity)?;
        let zero = Hash::new([0; 32].into());
        let mut invalid = Choice::from(0);
        for code in codes {
            if !strong(code.as_bytes(), self.held_floor) {
                return Err(Denial::InvalidBatch);
            }
            let candidate = Hash::new(Sha256::digest(code.as_bytes()));
            invalid |= candidate.ct_eq(&zero);
            for previous in self.issued.iter().chain(&batch) {
                invalid |= candidate.ct_eq(previous);
            }
            batch.push(candidate);
        }
        if bool::from(invalid) {
            return Err(Denial::InvalidBatch);
        }
        self.issued
            .try_reserve_exact(batch.len())
            .map_err(|_| Denial::Capacity)?;
        self.issued.append(&mut batch);
        self.current_start = start;
        self.spent = [Choice::from(0); MAX_CODES];
        Ok(())
    }

    /// Matching compromise upgrades revocation, even without a usable session,
    /// policy or clock. A disabled account can recover independently.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if live.compromised {
            self.terminal = Some(Denial::Compromised);
        } else if live.revoked && self.terminal.is_none() {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            self.issued = Vec::new();
            return Err(reason);
        }
        if !live.enabled {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn admit(&mut self, actor: Actor, live: Live, now: i64) -> Result<Policy, Denial> {
        self.observe(live)?;
        actor.require_direct_user(self.binding)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.binding.tenant_id)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        now.checked_add(
            policy
                .backoff_seconds
                .max(policy.regeneration_window_seconds),
        )
        .filter(|deadline| *deadline < i64::MAX)
        .ok_or(Denial::InvalidClock)?;
        Ok(policy)
    }

    // A valid tightening survives even a failed guess or refused rotation.
    fn record(&mut self, policy: Policy, now: i64) {
        self.held_floor = self.held_floor.max(policy.min_entropy_bits);
        self.last_now = now;
    }

    /// Count every admitted presentation including successes, misses,
    /// malformed inputs and replays. A full quiet interval resets the budget.
    /// A locked retry never moves the deadline.
    pub fn verify(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        now: i64,
        code: &str,
    ) -> Result<(), Denial> {
        self.verify_for(user.into(), live, now, code)
    }

    fn verify_for(&mut self, actor: Actor, live: Live, now: i64, code: &str) -> Result<(), Denial> {
        let policy = self.admit(actor, live, now)?;
        let deadline = now
            .checked_add(policy.backoff_seconds)
            .ok_or(Denial::InvalidClock)?;
        let attempts = if now >= self.reset_at {
            0
        } else {
            self.attempts
        };
        let next = attempts.checked_add(1).ok_or(Denial::Capacity)?;
        self.record(policy, now);
        if now < self.reset_at && (self.locked || attempts >= policy.max_attempts) {
            self.locked = true;
            return Err(Denial::Locked);
        }
        self.attempts = next;
        self.reset_at = deadline;
        self.locked = next == policy.max_attempts;
        self.burn(code.as_bytes())
    }

    fn burn(&mut self, code: &[u8]) -> Result<(), Denial> {
        let current = self
            .issued
            .get(self.current_start..)
            .filter(|batch| (1..=MAX_CODES).contains(&batch.len()))
            .ok_or(Denial::InvalidBatch)?;
        let zero = Hash::new([0; 32].into());
        let candidate = if strong(code, self.held_floor) {
            Hash::new(Sha256::digest(code))
        } else {
            zero.clone()
        };
        let mut valid = !candidate.ct_eq(&zero);
        let mut found = Choice::from(0);
        let mut hits = [Choice::from(0); MAX_CODES];
        // Include spent slots and reject ambiguous matches. Neither scan nor
        // burn branches on a secret index or stops at the first match.
        for ((hash, spent), hit) in current.iter().zip(self.spent).zip(&mut hits) {
            *hit = hash.ct_eq(&candidate);
            valid &= !hash.ct_eq(&zero) & !(*hit & (spent | found));
            found |= *hit;
        }
        let accepted = valid & found;
        for (spent, hit) in self.spent.iter_mut().zip(hits) {
            *spent |= hit & accepted;
        }
        if bool::from(accepted) {
            Ok(())
        } else {
            Err(Denial::InvalidCode)
        }
    }

    /// Replace the whole batch after independent MFA. Each successful rotation
    /// occupies one place in the rolling window until its exclusive deadline.
    /// The owner's presentation budget survives the generation advance.
    pub fn regenerate(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        now: i64,
        codes: &[&str],
    ) -> Result<Generation, Denial> {
        self.regenerate_for(user.into(), live, now, codes)
    }

    fn regenerate_for(
        &mut self,
        actor: Actor,
        live: Live,
        now: i64,
        codes: &[&str],
    ) -> Result<Generation, Denial> {
        let policy = self.admit(actor, live, now)?;
        let next = self
            .binding
            .generation
            .0
            .checked_add(1)
            .ok_or(Denial::GenerationExhausted)?;
        let expiry = now
            .checked_add(policy.regeneration_window_seconds)
            .ok_or(Denial::InvalidClock)?;
        self.record(policy, now);
        self.regeneration_expiries.retain(|until| now < *until);
        if self.regeneration_expiries.len() >= policy.max_regenerations {
            return Err(Denial::RegenerationLimit);
        }
        self.regeneration_expiries
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        self.replace_batch(codes)?;
        self.regeneration_expiries.push(expiry);
        self.binding.generation = Generation(next);
        Ok(self.binding.generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const A: &str = "6f24da71e0b953c84a";
    const B: &str = "0ca83d9e1b75f40623";
    const C: &str = "d739c2f41e8b506a23";
    const D: &str = "bb23691ad8c704f53e";
    const E: &str = "1db7023e5ca9f048b6";
    const LONG: &str = "cb107f935d6a248efa6715b2d43c097f68a3";
    const POLICY: Policy = Policy {
        tenant_id: 7,
        min_entropy_bits: MIN_ENTROPY_BITS,
        max_attempts: 3,
        backoff_seconds: 10,
        max_regenerations: 2,
        regeneration_window_seconds: 30,
    };

    fn live() -> Live {
        Live {
            binding: Binding::new(7, ActorId::new(11).unwrap(), Generation(1)).unwrap(),
            enabled: true,
            revoked: false,
            compromised: false,
            policy: Some(POLICY),
        }
    }

    fn owner(l: Live) -> Actor {
        Actor {
            tenant_id: Some(l.binding.tenant_id),
            user_id: l.binding.user_id,
            generation: l.binding.generation,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn guard(l: Live) -> Guard {
        Guard::new(l.binding, POLICY, &[A, B]).unwrap()
    }

    #[test]
    fn invalid_bindings_and_ineligible_actors_cannot_change_state() {
        let l = live();
        let actor = owner(l);
        for (tenant, generation) in [(0, 1), (-1, 1), (7, 0)] {
            assert!(matches!(
                Binding::new(tenant, actor.user_id, Generation(generation)),
                Err(InvalidBinding)
            ));
        }
        let mut g = guard(l);
        for other in [
            Actor {
                tenant_id: None,
                ..actor
            },
            Actor {
                tenant_id: Some(8),
                ..actor
            },
            Actor {
                user_id: ActorId::new(12).unwrap(),
                ..actor
            },
            Actor {
                generation: Generation(0),
                ..actor
            },
            Actor {
                generation: Generation(2),
                ..actor
            },
            Actor {
                guest: true,
                ..actor
            },
            Actor {
                impersonated: true,
                ..actor
            },
            Actor {
                agent: true,
                ..actor
            },
        ] {
            assert_eq!(g.verify_for(other, l, 99, A), Err(Forbidden));
            assert_eq!(g.regenerate_for(other, l, 99, &[C]), Err(Forbidden));
        }
        assert_eq!(
            g.verify_for(
                actor,
                Live {
                    enabled: false,
                    ..l
                },
                99,
                A
            ),
            Err(Forbidden)
        );
        assert_eq!(g.verify_for(actor, l, 0, A), Ok(()));
    }

    #[test]
    fn binding_precedes_both_latching_and_disclosure() {
        let l = live();
        let b = l.binding;
        for binding in [
            Binding { tenant_id: 8, ..b },
            Binding {
                user_id: ActorId::new(12).unwrap(),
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
        ] {
            let foreign = Live {
                binding,
                compromised: true,
                ..l
            };
            let mut g = guard(l);
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            assert_eq!(g.verify_for(owner(l), l, 0, A), Ok(()));
            assert_eq!(g.observe(Live { revoked: true, ..l }), Err(Revoked));
            assert_eq!(g.verify_for(owner(l), foreign, -1, B), Err(InvalidBinding));
            assert_eq!(g.observe(l), Err(Revoked));
        }
    }

    #[test]
    fn terminal_observation_precedes_all_gates_and_only_upgrades() {
        let l = live();
        let bad = Actor {
            guest: true,
            ..owner(l)
        };
        let revoked = Live {
            enabled: false,
            policy: None,
            revoked: true,
            ..l
        };
        let both = Live {
            compromised: true,
            ..revoked
        };
        for (event, reason) in [(revoked, Revoked), (both, Compromised)] {
            let mut g = guard(l);
            assert_eq!(g.verify_for(bad, event, -1, A), Err(reason));
            assert!(g.issued.is_empty());
            assert_eq!(
                g.regenerate_for(
                    bad,
                    Live {
                        enabled: false,
                        ..l
                    },
                    i64::MAX,
                    &[]
                ),
                Err(reason)
            );
            assert_eq!(g.observe(both), Err(Compromised));
            assert_eq!(g.observe(revoked), Err(Compromised));
            assert_eq!(g.verify_for(owner(l), l, 1, A), Err(Compromised));
        }
        let mut g = guard(l);
        assert_eq!(g.regenerate_for(bad, revoked, i64::MAX, &[]), Err(Revoked));
        assert_eq!(g.observe(l), Err(Revoked));
        assert_eq!(
            g.observe(Live {
                compromised: true,
                ..l
            }),
            Err(Compromised)
        );
    }

    #[test]
    fn strength_uses_the_actual_alphabet_and_rejects_predictable_or_malformed_codes() {
        let l = live();
        let oversized = "f".repeat(100_000);
        for weak in [
            "",
            "123456",
            "abc2df45",
            "d739c2f41e8b506a",
            "581370196842360975142",
            "0000000000000000000000",
            "1122334455667788990011",
            "2938614029386140293861",
            "1234567890123456789012",
            "2109876543210987654321",
            "0123456789abcdef01",
            "fedcba9876543210fe",
            "6382bffffe8015d927",
            "abcdabcdabcdabcdab",
            "0001011110001101100101",
            "A7c98da547c1d03bb8",
            "6f24da71e0b953c84a ",
            "6f24da71e0b953c84a\u{c}",
            "6f24da71e0b953c84a\u{3164}",
            "6f24da71e0b953c84a\u{fe00}",
            "6f24da71e0b953c84a\u{e0100}",
            &oversized,
        ] {
            assert!(matches!(
                Guard::new(l.binding, POLICY, &[weak]),
                Err(InvalidBatch)
            ));
            let mut g = guard(l);
            assert_eq!(
                g.regenerate_for(owner(l), l, 1, &[C, weak]),
                Err(InvalidBatch)
            );
            assert!(g.regeneration_expiries.is_empty());
            assert_eq!(g.verify_for(owner(l), l, 1, weak), Err(InvalidCode));
            assert_eq!(g.verify_for(owner(l), l, 1, B), Ok(()));
        }
        let decimal = "0581370196842360975142";
        let mut g = Guard::new(l.binding, POLICY, &[decimal]).unwrap();
        assert_eq!(g.verify_for(owner(l), l, 0, decimal), Ok(()));
        assert!(strong(A.as_bytes(), 71));
        assert!(!strong(A.as_bytes(), 72));
    }

    #[test]
    fn maximum_floor_fits_without_bcrypt_truncation() {
        let policy = Policy {
            min_entropy_bits: MAX_ENTROPY_BITS,
            ..POLICY
        };
        let l = Live {
            policy: Some(policy),
            ..live()
        };
        let code = format!("{LONG}{A}79d13ca80e42f56b7");
        assert_eq!(code.len(), MAX_CODE_BYTES);
        let mut g = Guard::new(l.binding, policy, &[&code]).unwrap();
        let overlong = format!("{code}8");
        assert!(matches!(
            Guard::new(l.binding, policy, &[&overlong]),
            Err(InvalidBatch)
        ));
        assert_eq!(g.verify_for(owner(l), l, 0, &overlong), Err(InvalidCode));
        assert_eq!(g.verify_for(owner(l), l, 0, &code), Ok(()));
    }

    #[test]
    fn invalid_policy_or_clock_never_poison_floor_time_or_attempts() {
        let l = live();
        let a = owner(l);
        let mut g = guard(l);
        assert_eq!(g.verify_for(a, l, 9, C), Err(InvalidCode));
        let strict = Policy {
            min_entropy_bits: 128,
            ..POLICY
        };
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..strict
            }),
            Some(Policy {
                min_entropy_bits: MIN_ENTROPY_BITS - 1,
                ..strict
            }),
            Some(Policy {
                min_entropy_bits: MAX_ENTROPY_BITS + 1,
                ..strict
            }),
            Some(Policy {
                max_attempts: 0,
                ..strict
            }),
            Some(Policy {
                max_attempts: MAX_ATTEMPTS + 1,
                ..strict
            }),
            Some(Policy {
                backoff_seconds: 0,
                ..strict
            }),
            Some(Policy {
                backoff_seconds: MAX_WINDOW_SECONDS + 1,
                ..strict
            }),
            Some(Policy {
                max_regenerations: 0,
                ..strict
            }),
            Some(Policy {
                max_regenerations: MAX_REGENERATIONS + 1,
                ..strict
            }),
            Some(Policy {
                regeneration_window_seconds: -1,
                ..strict
            }),
            Some(Policy {
                regeneration_window_seconds: MAX_WINDOW_SECONDS + 1,
                ..strict
            }),
        ] {
            let invalid = Live { policy, ..l };
            assert_eq!(g.verify_for(a, invalid, 90, A), Err(InvalidPolicy));
            assert_eq!(
                g.regenerate_for(a, invalid, 90, &[LONG]),
                Err(InvalidPolicy)
            );
        }
        let raised = Live {
            policy: Some(strict),
            ..l
        };
        for now in [
            i64::MIN,
            -1,
            8,
            i64::MAX - POLICY.regeneration_window_seconds,
            i64::MAX,
        ] {
            assert_eq!(g.verify_for(a, raised, now, A), Err(InvalidClock));
            assert_eq!(g.regenerate_for(a, raised, now, &[LONG]), Err(InvalidClock));
        }
        assert_eq!(
            (g.held_floor, g.last_now, g.attempts, g.reset_at),
            (MIN_ENTROPY_BITS, 9, 1, 19)
        );
        assert_eq!(g.verify_for(a, l, 9, A), Ok(()));
    }

    #[test]
    fn valid_tightening_survives_denial_relaxation_and_rotation() {
        let l = live();
        let a = owner(l);
        let raised = Live {
            policy: Some(Policy {
                min_entropy_bits: 128,
                ..POLICY
            }),
            ..l
        };
        let mut g = guard(l);
        assert_eq!(g.verify_for(a, raised, 1, A), Err(InvalidCode));
        assert_eq!(g.verify_for(a, l, 2, B), Err(InvalidCode));
        assert_eq!(g.regenerate_for(a, l, 3, &[C]), Err(InvalidBatch));
        assert_eq!(g.regenerate_for(a, l, 3, &[LONG]), Ok(Generation(2)));
        let new = Live {
            binding: g.binding,
            ..l
        };
        assert_eq!(
            g.regenerate_for(owner(new), new, 4, &[D]),
            Err(InvalidBatch)
        );
        assert_eq!(g.verify_for(owner(new), new, 4, LONG), Ok(()));
        assert_eq!(g.held_floor, 128);
    }

    #[test]
    fn burn_includes_last_slot_and_fails_closed_on_zero_or_duplicate() {
        let l = live();
        let a = owner(l);
        let mut g = guard(l);
        assert_eq!(g.verify_for(a, l, 0, B), Ok(()));
        assert_eq!(g.verify_for(a, l, 1, B), Err(InvalidCode));
        assert_eq!(g.verify_for(a, l, 2, A), Ok(()));
        assert_eq!(g.verify_for(a, l, 12, A), Err(InvalidCode));
        assert_eq!(g.verify_for(a, l, 12, B), Err(InvalidCode));
        for corrupt in [Hash::new([0; 32].into()), Hash::new(Sha256::digest(A))] {
            let mut g = guard(l);
            *g.issued.last_mut().unwrap() = corrupt;
            assert_eq!(g.verify_for(a, l, 1, A), Err(InvalidCode));
            assert!(g.spent.iter().all(|s| !bool::from(*s)));
        }
    }

    #[test]
    fn backoff_survives_regeneration_but_locked_retries_cannot_extend_it() {
        let l = live();
        let a = owner(l);
        let mut g = guard(l);
        assert_eq!(g.verify_for(a, l, 0, ""), Err(InvalidCode));
        assert_eq!(g.verify_for(a, l, 1, C), Err(InvalidCode));
        assert_eq!(g.verify_for(a, l, 2, A), Ok(()));
        assert_eq!(g.verify_for(a, l, 3, B), Err(Locked));
        assert_eq!(g.regenerate_for(a, l, 4, &[C]), Ok(Generation(2)));
        let new = Live {
            binding: g.binding,
            ..l
        };
        let relaxed = Live {
            policy: Some(Policy {
                max_attempts: MAX_ATTEMPTS,
                backoff_seconds: 1,
                ..POLICY
            }),
            ..new
        };
        assert_eq!(g.verify_for(owner(new), relaxed, 11, C), Err(Locked));
        assert_eq!(g.verify_for(owner(new), new, 12, C), Ok(()));
        assert_eq!(g.verify_for(owner(new), new, 12, C), Err(InvalidCode));
        assert_eq!(g.verify_for(owner(new), new, 11, C), Err(InvalidClock));
    }

    #[test]
    fn only_successful_regenerations_count_and_expire_individually() {
        let l = live();
        let a = owner(l);
        let mut g = guard(l);
        assert_eq!(g.verify_for(a, l, 0, A), Ok(()));
        for batch in [&[] as &[&str], &[C, C], &[C, B], &[A], &[C; MAX_CODES + 1]] {
            assert_eq!(g.regenerate_for(a, l, 1, batch), Err(InvalidBatch));
        }
        assert_eq!(g.regenerate_for(a, l, 1, &[C]), Ok(Generation(2)));
        let second = Live {
            binding: g.binding,
            ..l
        };
        assert_eq!(g.observe(Live { revoked: true, ..l }), Err(InvalidBinding));
        assert_eq!(g.verify_for(a, second, 2, C), Err(Forbidden));
        assert_eq!(g.verify_for(owner(second), second, 2, B), Err(InvalidCode));
        assert_eq!(
            g.regenerate_for(owner(second), second, 5, &[D]),
            Ok(Generation(3))
        );
        let third = Live {
            binding: g.binding,
            ..l
        };
        assert_eq!(
            g.regenerate_for(owner(third), third, 30, &[E]),
            Err(RegenerationLimit)
        );
        assert_eq!(g.verify_for(owner(third), third, 30, D), Ok(()));
        assert_eq!(
            g.regenerate_for(owner(third), third, 31, &[A]),
            Err(InvalidBatch)
        );
        assert_eq!(
            g.regenerate_for(owner(third), third, 31, &[E]),
            Ok(Generation(4))
        );
        let fourth = Live {
            binding: g.binding,
            ..l
        };
        assert_eq!(
            g.regenerate_for(owner(fourth), fourth, 34, &[LONG]),
            Err(RegenerationLimit)
        );
        assert_eq!(
            g.regenerate_for(owner(fourth), fourth, 35, &[LONG]),
            Ok(Generation(5))
        );
    }

    #[test]
    fn generation_and_history_exhaustion_preserve_current_codes() {
        let mut l = live();
        l.binding.generation = Generation(u64::MAX);
        let mut g = guard(l);
        assert_eq!(
            g.regenerate_for(owner(l), l, 1, &[C]),
            Err(GenerationExhausted)
        );
        assert_eq!(g.verify_for(owner(l), l, 0, A), Ok(()));
        let l = live();
        let mut g = guard(l);
        g.issued
            .resize_with(MAX_ISSUED_PER_OWNER, || Hash::new(Sha256::digest(B)));
        g.current_start = MAX_ISSUED_PER_OWNER - 1;
        assert_eq!(g.regenerate_for(owner(l), l, 1, &[C]), Err(Capacity));
        assert_eq!(g.verify_for(owner(l), l, 1, B), Ok(()));
    }
}
