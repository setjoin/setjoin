//! One exclusive guard per owner under the identity fence. Serialize verification,
//! regeneration and trusted status events. Persist burns, budgets and terminal
//! evidence even if later MFA steps fail. State loss requires reconciliation with
//! durable authority before use. Never reconstruct a fresh guard on retry.
//!
//! Only the presented code comes from the request. Use server-derived SHA-256
//! verifiers in memory only. The durable bcrypt claim and the proof required for
//! regeneration remain the caller's responsibility.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};

const MAX_CODES: usize = 10;
const MAX_ATTEMPTS: u8 = 5;
const MAX_COOLDOWN_SECONDS: i64 = 86_400;
// Refuse further issuance at capacity instead of forgetting a prior code.
const MAX_ISSUED_PER_OWNER: usize = 4096;

type Hash = CtOutput<Sha256>;

/// Internal outcomes only. Return one uniform refusal to clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Forbidden,
    Compromised,
    Revoked,
    InvalidPolicy,
    InvalidClock,
    InvalidBatch,
    Capacity,
    GenerationExhausted,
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
    /// One to five consecutive failed attempts.
    pub max_attempts: u8,
    /// One second to one day. Existing cooldowns keep their original deadline.
    pub cooldown_seconds: i64,
}

/// Independent, authoritative evidence. Missing or malformed policy is None.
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
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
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
    terminal: Option<Denial>,
    // Only the current suffix can authenticate. Keep the prefix solely to
    // refuse reissuance, including a spent code from a non-adjacent batch.
    issued: Vec<Hash>,
    current_start: usize,
    spent: [Choice; MAX_CODES],
    last_now: i64,
    failures: u8,
    locked_until: i64,
}

impl Guard {
    /// Initial issuance only. Supply SHA-256 of each exact lowercase hex code.
    pub fn new(binding: Binding, hashes: &[[u8; 32]]) -> Result<Self, Denial> {
        let mut guard = Self {
            binding,
            terminal: None,
            issued: Vec::new(),
            current_start: 0,
            spent: [Choice::from(0); MAX_CODES],
            last_now: 0,
            failures: 0,
            locked_until: 0,
        };
        guard.replace_batch(hashes)?;
        Ok(guard)
    }

    fn replace_batch(&mut self, hashes: &[[u8; 32]]) -> Result<(), Denial> {
        if !(1..=MAX_CODES).contains(&hashes.len()) {
            return Err(Denial::InvalidBatch);
        }
        let start = self.issued.len();
        if start.checked_add(hashes.len()).ok_or(Denial::Capacity)? > MAX_ISSUED_PER_OWNER {
            return Err(Denial::Capacity);
        }
        let mut invalid = Choice::from(0);
        let zero = Hash::new([0; 32].into());
        for (i, bytes) in hashes.iter().enumerate() {
            let hash = Hash::new((*bytes).into());
            invalid |= hash.ct_eq(&zero);
            for previous in &self.issued {
                invalid |= hash.ct_eq(previous);
            }
            for other in hashes.iter().take(i) {
                invalid |= hash.ct_eq(&Hash::new((*other).into()));
            }
        }
        if bool::from(invalid) {
            return Err(Denial::InvalidBatch);
        }
        self.issued
            .try_reserve_exact(hashes.len())
            .map_err(|_| Denial::Capacity)?;
        self.issued
            .extend(hashes.iter().map(|bytes| Hash::new((*bytes).into())));
        self.current_start = start;
        self.spent = [Choice::from(0); MAX_CODES];
        Ok(())
    }

    /// Clockless and independent of the requesting actor. Compromise can
    /// upgrade a prior revocation. No later event can downgrade either fence.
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

    fn admit(&mut self, actor: Actor, live: Live, now: i64) -> Result<(Policy, i64), Denial> {
        self.observe(live)?;
        actor.require_direct_user(self.binding)?;
        let policy = live
            .policy
            .filter(|p| {
                p.tenant_id == self.binding.tenant_id
                    && (1..=MAX_ATTEMPTS).contains(&p.max_attempts)
                    && (1..=MAX_COOLDOWN_SECONDS).contains(&p.cooldown_seconds)
            })
            .ok_or(Denial::InvalidPolicy)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let deadline = now
            .checked_add(policy.cooldown_seconds)
            .filter(|until| *until < i64::MAX)
            .ok_or(Denial::InvalidClock)?;
        Ok((policy, deadline))
    }

    /// Propose a fresh issuance under the current owner's independent MFA
    /// proof. Advance exactly once and preserve the owner's attempt budget.
    /// Withhold the new codes until the durable replacement commits.
    pub fn regenerate(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        now: i64,
        hashes: &[[u8; 32]],
    ) -> Result<Generation, Denial> {
        self.regenerate_for(user.into(), live, now, hashes)
    }

    fn regenerate_for(
        &mut self,
        actor: Actor,
        live: Live,
        now: i64,
        hashes: &[[u8; 32]],
    ) -> Result<Generation, Denial> {
        self.admit(actor, live, now)?;
        let next = self
            .binding
            .generation
            .0
            .checked_add(1)
            .ok_or(Denial::GenerationExhausted)?;
        self.replace_batch(hashes)?;
        self.binding.generation = Generation(next);
        self.last_now = now;
        Ok(self.binding.generation)
    }

    /// Trusted Unix seconds. Wrong, malformed and replayed codes consume
    /// the same budget. Locked attempts cannot extend the lock.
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
        let (policy, deadline) = self.admit(actor, live, now)?;
        if now < self.locked_until {
            return Err(Denial::Locked);
        }
        // A newly tightened cap applies before checking even a correct guess.
        if self.failures >= policy.max_attempts {
            self.lock_until(now, deadline);
            return Err(Denial::Locked);
        }
        if self.burn(code)? {
            self.last_now = now;
            self.failures = 0;
            self.locked_until = 0;
            return Ok(());
        }
        let failures = self.failures.checked_add(1).ok_or(Denial::InvalidPolicy)?;
        if failures >= policy.max_attempts {
            self.lock_until(now, deadline);
        } else {
            self.failures = failures;
            self.last_now = now;
        }
        Err(Denial::InvalidCode)
    }

    fn lock_until(&mut self, now: i64, deadline: i64) {
        self.last_now = now;
        self.locked_until = deadline;
        self.failures = 0;
    }

    fn burn(&mut self, code: &str) -> Result<bool, Denial> {
        let current = self
            .issued
            .get(self.current_start..)
            .filter(|batch| (1..=MAX_CODES).contains(&batch.len()))
            .ok_or(Denial::InvalidBatch)?;
        let zero = Hash::new([0; 32].into());
        // Match the issuer's four bytes encoded as eight lowercase hex digits.
        // Wrong lengths get eight NULs, which always fail the format check.
        let bytes = <&[u8; 8]>::try_from(code.as_bytes()).unwrap_or(&[0; 8]);
        let candidate = Hash::new(Sha256::digest(bytes));
        let mut valid = !candidate.ct_eq(&zero);
        for &byte in bytes {
            let hex = matches!(byte, b'0'..=b'9' | b'a'..=b'f');
            valid &= Choice::from(u8::from(hex));
        }
        let mut found = Choice::from(0);
        let mut hits = [Choice::from(0); MAX_CODES];
        // Include spent slots. Neither the scan nor the burn indexes by a
        // secret position. Even a corrupt duplicate must fail closed.
        for ((hash, spent), hit) in current.iter().zip(self.spent).zip(&mut hits) {
            *hit = hash.ct_eq(&candidate);
            valid &= !hash.ct_eq(&zero) & !(*hit & (spent | found));
            found |= *hit;
        }
        let accepted = valid & found;
        for (spent, hit) in self.spent.iter_mut().zip(hits) {
            *spent |= hit & accepted;
        }
        Ok(bool::from(accepted))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const FIRST: &str = "0000000a";
    const SECOND: &str = "1234abcd";
    const NEXT: &str = "abcdef01";
    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_attempts: 2,
        cooldown_seconds: 10,
    };

    fn hash(code: &str) -> [u8; 32] {
        Sha256::digest(code.as_bytes()).into()
    }

    fn live() -> Live {
        Live {
            binding: Binding::new(7, ActorId::new(11).unwrap(), Generation(1)).unwrap(),
            enabled: true,
            revoked: false,
            compromised: false,
            policy: Some(POLICY),
        }
    }

    fn actor(live: Live) -> Actor {
        Actor {
            domain_id: Some(live.binding.tenant_id),
            user_id: live.binding.user_id,
            generation: live.binding.generation,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn guard(live: Live) -> Guard {
        Guard::new(live.binding, &[hash(FIRST), hash(SECOND)]).unwrap()
    }

    #[test]
    fn invalid_bindings_and_batches_are_refused() {
        let b = live().binding;
        for (tenant, generation) in [(0, 1), (-1, 1), (7, 0)] {
            assert!(matches!(
                Binding::new(tenant, b.user_id, Generation(generation)),
                Err(InvalidBinding)
            ));
        }
        for hashes in [
            &[] as &[[u8; 32]],
            &[hash(NEXT), [0; 32]],
            &[hash(NEXT), hash("abcd1234"), hash(NEXT)],
            &[[1; 32]; MAX_CODES + 1],
        ] {
            assert!(matches!(Guard::new(b, hashes), Err(InvalidBatch)));
            let mut g = guard(live());
            assert_eq!(
                g.regenerate_for(actor(live()), live(), 20, hashes),
                Err(InvalidBatch)
            );
            assert_eq!(g.verify_for(actor(live()), live(), 0, FIRST), Ok(()));
        }
    }

    #[test]
    fn malformed_codes_cannot_match_even_with_a_corresponding_verifier() {
        let l = live();
        for code in [
            "0000000A",
            "0000000\u{c}",
            "00000\u{3164}",
            "00000\u{fe00}",
            "0000000 ",
        ] {
            let mut g = Guard::new(l.binding, &[hash(code)]).unwrap();
            assert_eq!(g.verify_for(actor(l), l, 0, code), Err(InvalidCode));
        }
        let mut g = Guard::new(l.binding, &[hash("\0\0\0\0\0\0\0\0")]).unwrap();
        assert_eq!(g.verify_for(actor(l), l, 0, ""), Err(InvalidCode));
    }

    #[test]
    fn every_position_burns_once_and_late_collisions_are_seen() {
        let l = live();
        let owner = actor(l);
        let codes = std::array::from_fn::<_, MAX_CODES, _>(|i| format!("{i:08x}"));
        let hashes = codes.each_ref().map(|code| hash(code));
        let mut g = Guard::new(l.binding, &hashes).unwrap();
        for code in &codes {
            assert_eq!(g.verify_for(owner, l, 0, code), Ok(()));
            assert_eq!(g.verify_for(owner, l, 0, code), Err(InvalidCode));
        }
        assert!(g.spent.iter().all(|spent| bool::from(*spent)));
        assert_eq!(g.verify_for(owner, l, 99, &codes[0]), Err(InvalidCode));

        // Corrupt the last slot to detect a scan stopping at the first hit.
        let mut g = guard(l);
        *g.issued.last_mut().unwrap() = Hash::new(hash(FIRST).into());
        assert_eq!(g.verify_for(owner, l, 0, FIRST), Err(InvalidCode));
        *g.issued.last_mut().unwrap() = Hash::new([0; 32].into());
        assert_eq!(g.verify_for(owner, l, 0, FIRST), Err(InvalidCode));
        assert!(g.spent.iter().all(|spent| !bool::from(*spent)));
    }

    #[test]
    fn only_a_direct_owner_can_attempt_or_regenerate() {
        let l = live();
        let owner = actor(l);
        let mut g = guard(l);
        for other in [
            Actor {
                domain_id: None,
                ..owner
            },
            Actor {
                domain_id: Some(8),
                ..owner
            },
            Actor {
                user_id: ActorId::new(12).unwrap(),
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
        ] {
            assert_eq!(g.verify_for(other, l, 100, FIRST), Err(Forbidden));
            assert_eq!(
                g.regenerate_for(other, l, 100, &[hash(NEXT)]),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.verify_for(
                owner,
                Live {
                    enabled: false,
                    ..l
                },
                100,
                FIRST
            ),
            Err(Forbidden)
        );
        assert_eq!(g.verify_for(owner, l, 0, FIRST), Ok(()));
    }

    #[test]
    fn only_bound_evidence_can_set_or_disclose_a_terminal_fence() {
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
            assert_eq!(g.verify_for(actor(l), l, 0, FIRST), Ok(()));
            assert_eq!(g.observe(Live { revoked: true, ..l }), Err(Revoked));
            assert_eq!(
                g.verify_for(actor(l), foreign, -1, SECOND),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(l), Err(Revoked));
        }
    }

    #[test]
    fn terminal_events_precede_all_other_checks_and_only_upgrade() {
        let l = live();
        let bad = Actor {
            guest: true,
            ..actor(l)
        };
        let revoked = Live {
            enabled: false,
            revoked: true,
            policy: None,
            ..l
        };
        let both = Live {
            compromised: true,
            ..revoked
        };
        for event in [
            revoked,
            both,
            Live {
                compromised: true,
                ..l
            },
        ] {
            let reason = if event.compromised {
                Compromised
            } else {
                Revoked
            };
            let mut g = guard(l);
            for _ in 0..POLICY.max_attempts {
                assert_eq!(g.verify_for(actor(l), l, 1, ""), Err(InvalidCode));
            }
            assert_eq!(g.verify_for(bad, event, -1, FIRST), Err(reason));
            assert!(g.issued.is_empty());
            assert_eq!(
                g.observe(Live {
                    enabled: false,
                    ..l
                }),
                Err(reason)
            );
            assert_eq!(g.regenerate_for(bad, both, i64::MAX, &[]), Err(Compromised));
            assert_eq!(g.observe(revoked), Err(Compromised));
            assert_eq!(g.verify_for(actor(l), l, 30, FIRST), Err(Compromised));
            assert_eq!(g.last_now, 1);
        }
        let mut g = guard(l);
        assert_eq!(g.regenerate_for(bad, revoked, i64::MAX, &[]), Err(Revoked));
        assert_eq!(g.observe(l), Err(Revoked));
    }

    #[test]
    fn invalid_policy_and_clock_never_change_burns_budget_or_watermark() {
        let l = live();
        let owner = actor(l);
        let mut g = guard(l);
        assert_eq!(g.verify_for(owner, l, 10, NEXT), Err(InvalidCode));
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..POLICY
            }),
            Some(Policy {
                max_attempts: 0,
                ..POLICY
            }),
            Some(Policy {
                max_attempts: MAX_ATTEMPTS + 1,
                ..POLICY
            }),
            Some(Policy {
                cooldown_seconds: 0,
                ..POLICY
            }),
            Some(Policy {
                cooldown_seconds: -1,
                ..POLICY
            }),
            Some(Policy {
                cooldown_seconds: MAX_COOLDOWN_SECONDS + 1,
                ..POLICY
            }),
        ] {
            let invalid = Live { policy, ..l };
            assert_eq!(g.verify_for(owner, invalid, 100, FIRST), Err(InvalidPolicy));
            assert_eq!(
                g.regenerate_for(owner, invalid, 100, &[hash(NEXT)]),
                Err(InvalidPolicy)
            );
        }
        for now in [
            i64::MIN,
            -1,
            9,
            i64::MAX - POLICY.cooldown_seconds,
            i64::MAX,
        ] {
            assert_eq!(g.verify_for(owner, l, now, FIRST), Err(InvalidClock));
            assert_eq!(g.verify_for(owner, l, now, NEXT), Err(InvalidClock));
            assert_eq!(
                g.regenerate_for(owner, l, now, &[hash(NEXT)]),
                Err(InvalidClock)
            );
        }
        assert_eq!((g.last_now, g.failures, g.locked_until), (10, 1, 0));
        assert_eq!(g.verify_for(owner, l, 10, FIRST), Ok(()));
    }

    #[test]
    fn malformed_misses_and_replay_share_an_expiring_owner_local_budget() {
        let l = live();
        let owner = actor(l);
        let other = Live {
            binding: Binding {
                user_id: ActorId::new(12).unwrap(),
                ..l.binding
            },
            ..l
        };
        let long = "a".repeat(100_000);
        for bad in [
            "",
            "1234567",
            "123456789",
            "0000000A",
            "0000000\u{c}",
            "00000\u{3164}",
            &long,
            NEXT,
        ] {
            let mut g = guard(l);
            assert_eq!(g.verify_for(owner, l, 1, FIRST), Ok(()));
            assert_eq!(g.verify_for(owner, l, 2, bad), Err(InvalidCode));
            assert_eq!(g.verify_for(owner, l, 3, FIRST), Err(InvalidCode));
            assert_eq!(g.verify_for(owner, l, 12, SECOND), Err(Locked));
            assert_eq!(
                guard(other).verify_for(actor(other), other, 3, FIRST),
                Ok(())
            );
            assert_eq!(g.verify_for(owner, l, 13, FIRST), Err(InvalidCode));
            assert_eq!(g.verify_for(owner, l, 13, SECOND), Ok(()));
        }
    }

    #[test]
    fn tighter_cap_locks_before_verification_and_relaxation_does_not_shorten_it() {
        let l = live();
        let owner = actor(l);
        let mut g = guard(l);
        let strict = Live {
            policy: Some(Policy {
                max_attempts: 1,
                ..POLICY
            }),
            ..l
        };
        let relaxed = Live {
            policy: Some(Policy {
                max_attempts: MAX_ATTEMPTS,
                cooldown_seconds: 1,
                ..POLICY
            }),
            ..l
        };
        assert_eq!(g.verify_for(owner, l, 0, NEXT), Err(InvalidCode));
        assert_eq!(g.verify_for(owner, strict, 1, FIRST), Err(Locked));
        assert_eq!(g.verify_for(owner, relaxed, 10, FIRST), Err(Locked));
        assert_eq!(g.verify_for(owner, relaxed, 11, FIRST), Ok(()));
    }

    #[test]
    fn regeneration_replaces_the_whole_batch_without_reopening_attempts_or_old_codes() {
        let l = live();
        let owner = actor(l);
        let mut g = guard(l);
        assert_eq!(g.verify_for(owner, l, 0, FIRST), Ok(()));
        for old in [FIRST, SECOND] {
            assert_eq!(
                g.regenerate_for(owner, l, 20, &[hash(NEXT), hash(old)]),
                Err(InvalidBatch)
            );
        }
        assert_eq!(g.verify_for(owner, l, 1, FIRST), Err(InvalidCode));
        assert_eq!(g.verify_for(owner, l, 1, NEXT), Err(InvalidCode));
        assert_eq!(
            g.regenerate_for(owner, l, 2, &[hash(NEXT)]),
            Ok(Generation(2))
        );
        let second = Live {
            binding: g.binding,
            ..l
        };
        assert_eq!(
            g.observe(Live {
                compromised: true,
                ..l
            }),
            Err(InvalidBinding)
        );
        assert_eq!(g.verify_for(owner, l, 10, SECOND), Err(InvalidBinding));
        assert_eq!(g.verify_for(owner, second, 10, NEXT), Err(Forbidden));
        assert_eq!(g.verify_for(actor(second), second, 10, NEXT), Err(Locked));
        assert_eq!(
            g.verify_for(actor(second), second, 11, SECOND),
            Err(InvalidCode)
        );
        assert_eq!(g.verify_for(actor(second), second, 11, NEXT), Ok(()));
        assert_eq!(
            g.regenerate_for(actor(second), second, 12, &[hash(FIRST)]),
            Err(InvalidBatch)
        );
        assert_eq!(
            g.regenerate_for(actor(second), second, 12, &[hash("abcdef02")]),
            Ok(Generation(3))
        );
        let third = Live {
            binding: g.binding,
            ..l
        };
        assert_eq!(
            g.regenerate_for(actor(third), third, 13, &[hash(SECOND)]),
            Err(InvalidBatch)
        );
        assert_eq!(g.verify_for(actor(third), third, 13, "abcdef02"), Ok(()));
    }

    #[test]
    fn generation_and_history_exhaustion_leave_the_current_batch_intact() {
        let l = live();
        let last = Live {
            binding: Binding {
                generation: Generation(u64::MAX),
                ..l.binding
            },
            ..l
        };
        let mut g = guard(last);
        assert_eq!(
            g.regenerate_for(actor(last), last, 1, &[hash(NEXT)]),
            Err(GenerationExhausted)
        );
        assert_eq!(g.verify_for(actor(last), last, 0, FIRST), Ok(()));

        let mut g = guard(l);
        g.issued
            .resize_with(MAX_ISSUED_PER_OWNER - 1, || Hash::new(hash(FIRST).into()));
        g.current_start = g.issued.len() - 1;
        assert_eq!(
            g.regenerate_for(actor(l), l, 1, &[hash(NEXT), hash("abcdef02")]),
            Err(Capacity)
        );
        assert_eq!(g.verify_for(actor(l), l, 0, FIRST), Ok(()));
        assert_eq!(
            g.regenerate_for(actor(l), l, 1, &[hash(NEXT)]),
            Ok(Generation(2))
        );
    }
}
