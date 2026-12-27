//! Keep one exclusive guard per enrolled credential under the identity fence.
//! Only the code comes from the request. Use trusted Unix seconds, live tenant
//! policy and authoritative credential status. Never recreate on retry or
//! reuse a seed across bindings. Losing state requires re-enrollment.
//!
//! This local guard does not replace durable, cross-process claim and failure
//! accounting. Persist terminal observations even when verification fails.
#![forbid(unsafe_code)]

pub use crate::totp_seed_provision_guard::Algorithm;
use ring::hmac;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::ops::RangeInclusive;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};

const STEP_SECONDS: u64 = 30;
const MAX_ATTEMPTS: u8 = 5;
const MAX_COOLDOWN_SECONDS: i64 = 86_400;

/// Internal reasons only. Return a uniform refusal at the transport boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Forbidden,
    Revoked,
    Compromised,
    InvalidPolicy,
    InvalidClock,
    CounterExhausted,
    Locked,
    InvalidCode,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    credential_id: i64,
    generation: Generation,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        credential_id: i64,
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || credential_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            credential_id,
            generation,
        })
    }
}

#[derive(Clone, Copy)]
pub enum Mode {
    Totp(Algorithm),
    /// RFC 4226 uses SHA-1 and starts at counter zero.
    Hotp,
}

#[derive(Clone, Copy)]
pub enum Status {
    Active,
    Disabled,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    /// Zero or one. Symmetric for TOTP, forward only for HOTP.
    pub max_drift_steps: u8,
    /// One to five consecutive failed verifications.
    pub max_attempts: u8,
    /// One second to one day. An existing lock keeps its original deadline.
    pub cooldown_seconds: i64,
}

impl Policy {
    pub fn standard(tenant_id: i64) -> Self {
        Self {
            tenant_id,
            max_drift_steps: 1,
            max_attempts: MAX_ATTEMPTS,
            cooldown_seconds: 900,
        }
    }

    fn valid_for(self, tenant_id: i64) -> bool {
        self.tenant_id == tenant_id
            && self.max_drift_steps <= 1
            && (1..=MAX_ATTEMPTS).contains(&self.max_attempts)
            && (1..=MAX_COOLDOWN_SECONDS).contains(&self.cooldown_seconds)
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    /// Missing or malformed policy must be supplied as None.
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
    mode: Mode,
    width: usize,
    key: Result<hmac::Key, Denial>,
    last_used_step: Option<u64>,
    last_now: i64,
    failures: u8,
    locked_until: i64,
}

impl Guard {
    /// Pin the server's decoded seed (20..=64 bytes) and 6 or 8 digits. Include any
    /// counter already spent at enrollment (None means no prior claim).
    pub fn new(
        binding: Binding,
        mode: Mode,
        digits: u8,
        seed: &[u8],
        last_used_step: Option<u64>,
    ) -> Result<Self, Denial> {
        if !matches!(digits, 6 | 8) {
            return Err(Denial::InvalidPolicy);
        }
        if !(20..=64).contains(&seed.len()) {
            return Err(Denial::InvalidBinding);
        }
        let first = seed.first().ok_or(Denial::InvalidBinding)?;
        let variation = seed.iter().fold(0u8, |acc, byte| acc | (byte ^ first));
        if bool::from(variation.ct_eq(&0)) {
            return Err(Denial::InvalidBinding);
        }
        let algorithm = match mode {
            Mode::Hotp | Mode::Totp(Algorithm::Sha1) => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Mode::Totp(Algorithm::Sha256) => hmac::HMAC_SHA256,
            Mode::Totp(Algorithm::Sha512) => hmac::HMAC_SHA512,
        };
        Ok(Self {
            binding,
            mode,
            width: usize::from(digits),
            key: Ok(hmac::Key::new(algorithm, seed)),
            last_used_step,
            last_now: 0,
            failures: 0,
            locked_until: 0,
        })
    }

    /// Clockless observation. Drop the key on the first matching terminal
    /// event. A later active or disabled snapshot cannot undo that decision.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let Err(reason) = &self.key {
            return Err(*reason);
        }
        let reason = match live.status {
            Status::Active => return Ok(()),
            Status::Disabled => return Err(Denial::Forbidden),
            Status::Revoked => Denial::Revoked,
            Status::Compromised => Denial::Compromised,
        };
        self.key = Err(reason);
        Err(reason)
    }

    /// Verify and claim atomically. Return the counter to persist.
    pub fn verify(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        now: i64,
        code: &str,
    ) -> Result<u64, Denial> {
        self.verify_for(user.into(), live, now, code)
    }

    fn verify_for(
        &mut self,
        actor: Actor,
        live: Live,
        now: i64,
        code: &str,
    ) -> Result<u64, Denial> {
        self.observe(live)?;
        actor.require_direct_user(self.binding)?;
        let policy = live
            .policy
            .filter(|p| p.valid_for(self.binding.tenant_id))
            .ok_or(Denial::InvalidPolicy)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let deadline = now
            .checked_add(policy.cooldown_seconds)
            .filter(|until| *until < i64::MAX)
            .ok_or(Denial::InvalidClock)?;
        if now < self.locked_until {
            return Err(Denial::Locked);
        }

        let window = self.window(now, policy.max_drift_steps)?;
        // A tighter policy can put existing failures over the new cap.
        if self.failures >= policy.max_attempts {
            self.lock_until(now, deadline);
            return Err(Denial::Locked);
        }
        let matched = self.matching_step(window, code.as_bytes())?;
        if let Some(step) = matched {
            self.last_used_step = Some(step);
            self.last_now = now;
            self.failures = 0;
            self.locked_until = 0;
            return Ok(step);
        }

        // Malformed, wrong and spent codes consume exactly the same budget.
        let failures = self.failures.checked_add(1).ok_or(Denial::InvalidPolicy)?;
        if failures >= policy.max_attempts {
            self.lock_until(now, deadline);
        } else {
            self.last_now = now;
            self.failures = failures;
        }
        Err(Denial::InvalidCode)
    }

    fn lock_until(&mut self, now: i64, deadline: i64) {
        self.last_now = now;
        self.locked_until = deadline;
        self.failures = 0;
    }

    fn window(&self, now: i64, drift: u8) -> Result<RangeInclusive<u64>, Denial> {
        let drift = u64::from(drift);
        let (first, current) = match self.mode {
            Mode::Totp(_) => {
                let step = u64::try_from(now).map_err(|_| Denial::InvalidClock)? / STEP_SECONDS;
                // There is no step before the Unix epoch.
                (step.saturating_sub(drift), step)
            }
            Mode::Hotp => {
                let next = match self.last_used_step {
                    None => 0,
                    Some(step) => step.checked_add(1).ok_or(Denial::CounterExhausted)?,
                };
                (next, next)
            }
        };
        let last = current.checked_add(drift).ok_or(Denial::CounterExhausted)?;
        Ok(first..=last)
    }

    fn matching_step(
        &self,
        window: RangeInclusive<u64>,
        code: &[u8],
    ) -> Result<Option<u64>, Denial> {
        if code.len() != self.width {
            return Ok(None);
        }
        let key = self.key.as_ref().map_err(|reason| *reason)?;
        let presented = CtOutput::<Sha256>::new(Sha256::digest(code));
        let zero = CtOutput::new([0; 32].into());
        let mut valid = !presented.ct_eq(&zero);
        let mut found = Choice::from(0);
        let mut matched = 0u64;
        // Always compare the full window, including spent steps. Select the
        // highest fresh match and reject collisions with any spent match.
        for step in window {
            let expected = expected_code(key, step, self.width)?;
            let hit = expected.ct_eq(&presented);
            let fresh = self
                .last_used_step
                .map_or(Choice::from(1), |used| step.ct_gt(&used));
            valid &= !expected.ct_eq(&zero) & !(hit & !fresh);
            matched = u64::conditional_select(&matched, &step, hit & fresh);
            found |= hit & fresh;
        }
        Ok(bool::from(valid & found).then_some(matched))
    }
}

fn expected_code(key: &hmac::Key, step: u64, width: usize) -> Result<CtOutput<Sha256>, Denial> {
    let tag = hmac::sign(key, &step.to_be_bytes());
    let mac = tag.as_ref();
    if bool::from(mac.iter().fold(0u8, |acc, byte| acc | byte).ct_eq(&0)) {
        return Err(Denial::InvalidBinding);
    }
    let offset = mac.last().ok_or(Denial::InvalidBinding)? & 0x0f;
    // RFC 4226 dynamic truncation without secret-dependent memory access.
    let prefix = mac.first_chunk::<19>().ok_or(Denial::InvalidBinding)?;
    let mut value = 0u32;
    for (index, bytes) in (0u8..16).zip(prefix.array_windows::<4>()) {
        let word = u32::from_be_bytes(*bytes) & 0x7fff_ffff;
        value = u32::conditional_select(&value, &word, index.ct_eq(&offset));
    }
    let mut buffer = [0u8; 8];
    let digits = buffer.get_mut(..width).ok_or(Denial::InvalidPolicy)?;
    for digit in digits.iter_mut().rev() {
        let remainder = u8::try_from(value % 10).map_err(|_| Denial::InvalidPolicy)?;
        *digit = b'0'.checked_add(remainder).ok_or(Denial::InvalidPolicy)?;
        value /= 10;
    }
    Ok(CtOutput::new(Sha256::digest(digits)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    // Public RFC 4226 Appendix D / RFC 6238 Appendix B test inputs.
    const SEED: &[u8] = b"12345678901234567890";
    const TOTP: Mode = Mode::Totp(Algorithm::Sha1);

    fn binding() -> Binding {
        Binding::new(1, ActorId::new(2).unwrap(), 3, Generation(4)).unwrap()
    }

    fn actor() -> Actor {
        Actor {
            domain_id: Some(1),
            user_id: binding().user_id,
            generation: Generation(4),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            status: Status::Active,
            policy: Some(Policy::standard(1)),
        }
    }

    fn guard(mode: Mode) -> Guard {
        Guard::new(binding(), mode, 6, SEED, None).unwrap()
    }

    #[test]
    fn rfc6238_profiles_leading_zeroes_and_large_time() {
        for (algorithm, seed, first, second, last) in [
            (Algorithm::Sha1, SEED, "94287082", "07081804", "65353130"),
            (
                Algorithm::Sha256,
                b"12345678901234567890123456789012",
                "46119246",
                "68084774",
                "77737706",
            ),
            (
                Algorithm::Sha512,
                b"1234567890123456789012345678901234567890123456789012345678901234",
                "90693936",
                "25091201",
                "47863826",
            ),
        ] {
            let mut g = Guard::new(binding(), Mode::Totp(algorithm), 8, seed, None).unwrap();
            for (now, code) in [(59, first), (1_111_111_109, second), (20_000_000_000, last)] {
                assert_eq!(
                    g.verify_for(actor(), live(), now, code),
                    Ok((now / 30) as u64)
                );
            }
        }
        let mut g = guard(TOTP);
        assert_eq!(
            g.verify_for(actor(), live(), 1_111_111_109, "81804"),
            Err(InvalidCode)
        );
        assert_eq!(
            g.verify_for(actor(), live(), 1_111_111_109, "081804"),
            Ok(37_037_036)
        );
    }

    #[test]
    fn rfc4226_counters_do_not_follow_wall_time_or_failed_guesses() {
        let mut g = guard(Mode::Hotp);
        let strict = Live {
            policy: Some(Policy {
                max_drift_steps: 0,
                ..Policy::standard(1)
            }),
            ..live()
        };
        assert_eq!(
            g.verify_for(actor(), strict, 900, "287082"),
            Err(InvalidCode)
        );
        for (step, code) in [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(g.verify_for(actor(), strict, 900, code), Ok(step as u64));
            assert_eq!(g.verify_for(actor(), strict, 900, code), Err(InvalidCode));
        }

        let mut g = guard(Mode::Hotp);
        assert_eq!(g.verify_for(actor(), live(), 0, "359152"), Err(InvalidCode));
        assert_eq!(g.verify_for(actor(), live(), 0, "287082"), Ok(1));
        assert_eq!(g.verify_for(actor(), live(), 0, "755224"), Err(InvalidCode));
        assert_eq!(g.verify_for(actor(), live(), 0, "359152"), Ok(2));
        for step in [u64::MAX - 1, u64::MAX] {
            let mut g = Guard::new(binding(), Mode::Hotp, 6, SEED, Some(step)).unwrap();
            assert_eq!(
                g.verify_for(actor(), live(), 900, "755224"),
                Err(CounterExhausted)
            );
            assert_eq!(
                (g.last_now, g.failures, g.last_used_step),
                (0, 0, Some(step))
            );
        }
    }

    #[test]
    fn counter_overflow_precedes_a_tightened_lock_and_preserves_the_budget() {
        let mut g = Guard::new(binding(), Mode::Hotp, 6, SEED, Some(u64::MAX - 1)).unwrap();
        let strict = Live {
            policy: Some(Policy {
                max_drift_steps: 0,
                ..Policy::standard(1)
            }),
            ..live()
        };
        assert_eq!(g.verify_for(actor(), strict, 10, ""), Err(InvalidCode));
        let tightened = Live {
            policy: Some(Policy {
                max_attempts: 1,
                ..Policy::standard(1)
            }),
            ..live()
        };
        assert_eq!(
            g.verify_for(actor(), tightened, 100, ""),
            Err(CounterExhausted)
        );
        assert_eq!((g.last_now, g.failures, g.locked_until), (10, 1, 0));
    }

    #[test]
    fn drift_is_at_most_one_step_and_never_reopens_the_fence() {
        let mut g = guard(TOTP);
        assert_eq!(g.verify_for(actor(), live(), 0, "755224"), Ok(0));
        assert_eq!(
            g.verify_for(actor(), live(), 29, "359152"),
            Err(InvalidCode)
        );
        assert_eq!(g.verify_for(actor(), live(), 29, "287082"), Ok(1));
        for (now, code) in [
            (29, "287082"),
            (30, "755224"),
            (59, "287082"),
            (60, "287082"),
        ] {
            assert_eq!(g.verify_for(actor(), live(), now, code), Err(InvalidCode));
            assert_eq!(g.last_used_step, Some(1));
        }
        assert_eq!(g.verify_for(actor(), live(), 60, "359152"), Ok(2));
        assert_eq!(g.failures, 0);

        let mut lagged = guard(TOTP);
        assert_eq!(
            lagged.verify_for(actor(), live(), 60, "755224"),
            Err(InvalidCode)
        );
        assert_eq!(lagged.verify_for(actor(), live(), 60, "287082"), Ok(1));

        let strict = Live {
            policy: Some(Policy {
                max_drift_steps: 0,
                ..Policy::standard(1)
            }),
            ..live()
        };
        let mut strict_guard = guard(TOTP);
        for code in ["755224", "359152"] {
            assert_eq!(
                strict_guard.verify_for(actor(), strict, 59, code),
                Err(InvalidCode)
            );
        }
        assert_eq!(
            strict_guard.verify_for(actor(), strict, 59, "287082"),
            Ok(1)
        );

        let mut enrolled = Guard::new(binding(), TOTP, 6, SEED, Some(2)).unwrap();
        for code in ["755224", "287082", "359152"] {
            assert_eq!(
                enrolled.verify_for(actor(), live(), 30, code),
                Err(InvalidCode)
            );
        }
        assert_eq!(enrolled.verify_for(actor(), live(), 60, "969429"), Ok(3));
    }

    #[test]
    fn invalid_enrollment_is_refused() {
        for (tenant, credential, generation) in
            [(0, 3, 4), (-1, 3, 4), (1, 0, 4), (1, -1, 4), (1, 3, 0)]
        {
            assert_eq!(
                Binding::new(tenant, actor().user_id, credential, Generation(generation)).err(),
                Some(InvalidBinding)
            );
        }
        for seed in [b"".as_slice(), &[1; 19], &[0; 20], &[9; 64], &[1; 65]] {
            assert_eq!(
                Guard::new(binding(), TOTP, 6, seed, None).err(),
                Some(InvalidBinding)
            );
        }
        for digits in [0, 5, 7, 9, u8::MAX] {
            assert_eq!(
                Guard::new(binding(), TOTP, digits, SEED, None).err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn invalid_policy_and_clock_cannot_advance_or_clear_state() {
        let mut g = guard(TOTP);
        assert_eq!(g.verify_for(actor(), live(), 30, "755224"), Ok(0));
        assert_eq!(
            g.verify_for(actor(), live(), 31, "755224"),
            Err(InvalidCode)
        );
        let p = Policy::standard(1);
        for policy in [
            None,
            Some(Policy::standard(2)),
            Some(Policy {
                max_drift_steps: 2,
                ..p
            }),
            Some(Policy {
                max_drift_steps: u8::MAX,
                ..p
            }),
            Some(Policy {
                max_attempts: 0,
                ..p
            }),
            Some(Policy {
                max_attempts: 6,
                ..p
            }),
            Some(Policy {
                cooldown_seconds: 0,
                ..p
            }),
            Some(Policy {
                cooldown_seconds: -1,
                ..p
            }),
            Some(Policy {
                cooldown_seconds: 86_401,
                ..p
            }),
            Some(Policy {
                cooldown_seconds: i64::MAX,
                ..p
            }),
        ] {
            let bad = Live { policy, ..live() };
            assert_eq!(
                g.verify_for(actor(), bad, 900, "287082"),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 30, i64::MAX - 900, i64::MAX - 899, i64::MAX] {
            assert_eq!(
                g.verify_for(actor(), live(), now, "287082"),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            (g.last_now, g.failures, g.locked_until, g.last_used_step),
            (31, 1, 0, Some(0))
        );
        assert_eq!(g.verify_for(actor(), live(), 31, "287082"), Ok(1));
    }

    #[test]
    fn only_direct_owners_can_spend_attempts() {
        let mut g = guard(TOTP);
        for other in [
            Actor {
                domain_id: None,
                ..actor()
            },
            Actor {
                domain_id: Some(2),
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
                agent: true,
                ..actor()
            },
            Actor {
                impersonated: true,
                ..actor()
            },
        ] {
            assert_eq!(g.verify_for(other, live(), 59, "287082"), Err(Forbidden));
        }
        let disabled = Live {
            status: Status::Disabled,
            ..live()
        };
        assert_eq!(
            g.verify_for(actor(), disabled, 59, "287082"),
            Err(Forbidden)
        );
        assert_eq!((g.last_now, g.failures, g.last_used_step), (0, 0, None));
        assert_eq!(g.verify_for(actor(), live(), 30, "287082"), Ok(1));
    }

    #[test]
    fn matching_terminal_evidence_outlives_bad_input_and_locks() {
        let bad_actor = Actor {
            guest: true,
            ..actor()
        };
        let disabled = Live {
            status: Status::Disabled,
            ..live()
        };
        for (status, reason) in [
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
        ] {
            let event = Live {
                status,
                policy: None,
                ..live()
            };
            let mut notified = guard(TOTP);
            assert_eq!(notified.observe(event), Err(reason));
            assert_eq!(
                notified.verify_for(actor(), live(), 30, "287082"),
                Err(reason)
            );
            for now in [-1, 31, i64::MAX] {
                let mut g = guard(TOTP);
                for _ in 0..5 {
                    assert_eq!(g.verify_for(actor(), live(), 30, ""), Err(InvalidCode));
                }
                assert_eq!(g.verify_for(bad_actor, event, now, ""), Err(reason));
                assert_eq!(g.verify_for(actor(), disabled, -1, ""), Err(reason));
                assert_eq!(
                    g.verify_for(actor(), live(), 1_111_111_109, "081804"),
                    Err(reason)
                );
                assert_eq!(g.last_now, 30);
                assert!(g.key.is_err());
            }
        }
    }

    #[test]
    fn binding_precedes_both_terminal_observation_and_disclosure() {
        for other in [
            Binding {
                tenant_id: 9,
                ..binding()
            },
            Binding {
                user_id: ActorId::new(9).unwrap(),
                ..binding()
            },
            Binding {
                credential_id: 9,
                ..binding()
            },
            Binding {
                generation: Generation(9),
                ..binding()
            },
        ] {
            let mut g = guard(TOTP);
            let foreign = Live {
                binding: other,
                status: Status::Compromised,
                ..live()
            };
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            assert_eq!(g.verify_for(actor(), live(), 30, "287082"), Ok(1));
            assert_eq!(
                g.observe(Live {
                    status: Status::Revoked,
                    ..live()
                }),
                Err(Revoked)
            );
            assert_eq!(g.verify_for(actor(), foreign, -1, ""), Err(InvalidBinding));
            assert_eq!(g.observe(live()), Err(Revoked));
        }
    }

    #[test]
    fn default_lock_is_local_and_malformed_codes_share_one_budget() {
        let mut g = guard(Mode::Hotp);
        for code in ["", "75522\n", " 755224", "75522x", "755225"] {
            let refusal = g.verify_for(actor(), live(), 30, code).unwrap_err();
            assert_eq!(format!("{refusal:?}"), "InvalidCode");
        }
        assert_eq!(g.locked_until, 930);
        let other = Live {
            binding: Binding {
                credential_id: 5,
                ..binding()
            },
            ..live()
        };
        let mut independent = Guard::new(other.binding, Mode::Hotp, 6, SEED, None).unwrap();
        assert_eq!(independent.verify_for(actor(), other, 30, "755224"), Ok(0));
        assert_eq!(g.verify_for(actor(), live(), 929, "755224"), Err(Locked));
        assert_eq!(g.locked_until, 930);
        assert_eq!(g.verify_for(actor(), live(), 930, "755224"), Ok(0));
    }

    #[test]
    fn cooldown_expires_without_resetting_replay_and_tighter_policy_applies_immediately() {
        let mut g = guard(TOTP);
        let tight = Live {
            policy: Some(Policy {
                max_attempts: 2,
                cooldown_seconds: 5,
                ..Policy::standard(1)
            }),
            ..live()
        };
        assert_eq!(g.verify_for(actor(), live(), 30, "287082"), Ok(1));
        for _ in 0..2 {
            assert_eq!(
                g.verify_for(actor(), live(), 30, "287082"),
                Err(InvalidCode)
            );
        }
        assert_eq!(g.verify_for(actor(), tight, 31, "359152"), Err(Locked));
        assert_eq!(g.verify_for(actor(), live(), 35, "359152"), Err(Locked));
        assert_eq!(g.verify_for(actor(), tight, 36, "287082"), Err(InvalidCode));
        assert_eq!(g.verify_for(actor(), tight, 36, "755224"), Err(InvalidCode));
        assert_eq!(g.verify_for(actor(), tight, 40, "359152"), Err(Locked));
        assert_eq!(g.verify_for(actor(), tight, 41, "359152"), Ok(2));
        assert_eq!((g.failures, g.locked_until), (0, 0));
    }
}
