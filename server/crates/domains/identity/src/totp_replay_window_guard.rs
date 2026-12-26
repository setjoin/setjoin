//! Process-local RFC 6238 guard. Keep one exclusive instance per enrollment,
//! including its terminal state. Recreating it loses replay and lockout history.
//! The durable identity cycle still owns cross-process claims and login policy.
#![forbid(unsafe_code)]

use ring::hmac;
use sha2::{digest::CtOutput, Sha512};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

const STEP_SECONDS: u64 = 30;
const MAX_BACKOFF_SECONDS: i64 = 86_400;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: i64,
    pub credential_id: i64,
}

/// Supply from the authenticated session or verified pending principal.
#[derive(Clone, Copy)]
pub struct Actor {
    pub tenant_id: i64,
    pub user_id: i64,
    pub enabled: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Status {
    Enabled,
    Disabled,
    Revoked,
}

/// Fresh server-side evidence, independent of the requesting actor.
#[derive(Clone, Copy)]
pub struct Credential {
    pub binding: Binding,
    pub status: Status,
}

/// Fixed at enrollment. Allow 6 or 8 digits, at most one neighboring
/// step on either side, 1..=5 failures and 1..=86400 seconds of backoff.
#[derive(Clone, Copy)]
pub struct Policy {
    pub digits: u8,
    pub skew_steps: u8,
    pub failure_limit: u8,
    pub initial_backoff_seconds: i64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            digits: 6,
            skew_steps: 1,
            failure_limit: 5,
            initial_backoff_seconds: 900,
        }
    }
}

/// Uniform refusal, including for replays and locked or unknown credentials.
#[derive(Debug, Eq, PartialEq)]
pub struct Denied;

pub struct TotpReplayWindowGuard {
    binding: Binding,
    policy: Policy,
    // None is terminal. No rekey, reset or clone operation.
    key: Option<hmac::Key>,
    last_used_step: Option<u64>,
    last_seen: i64,
    failures: u8,
    locked_until: i64,
    backoff_seconds: i64,
}

impl TotpReplayWindowGuard {
    /// Enroll once with a fresh decoded key (16..=64 bytes). A replacement
    /// factor needs a new credential ID. Never enroll from a login request.
    pub fn new(credential: Credential, secret: &[u8], policy: Policy) -> Result<Self, Denied> {
        let binding = credential.binding;
        if binding.tenant_id <= 0
            || binding.user_id <= 0
            || binding.credential_id <= 0
            || credential.status != Status::Enabled
            || !matches!(policy.digits, 6 | 8)
            || policy.skew_steps > 1
            || !(1..=5).contains(&policy.failure_limit)
            || !(1..=MAX_BACKOFF_SECONDS).contains(&policy.initial_backoff_seconds)
            || !(16..=64).contains(&secret.len())
        {
            return Err(Denied);
        }

        // Compare the zero-padded HMAC block at a fixed width.
        let mut block = [0u8; 64];
        for (dst, src) in block.iter_mut().zip(secret) {
            *dst = *src;
        }
        if CtOutput::<Sha512>::new(block.into()) == CtOutput::new([0; 64].into()) {
            return Err(Denied);
        }
        Ok(Self {
            binding,
            policy,
            key: Some(hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret)),
            last_used_step: None,
            last_seen: 0,
            failures: 0,
            locked_until: 0,
            backoff_seconds: policy.initial_backoff_seconds,
        })
    }

    /// Latch matching terminal evidence even without a verification attempt.
    pub fn observe(&mut self, credential: Credential) {
        if credential.binding == self.binding && credential.status != Status::Enabled {
            self.key = None;
        }
    }

    /// Verify and claim in one exclusive operation. Use trusted Unix seconds.
    /// Wrong, malformed and spent codes all consume the same failure budget.
    pub fn verify(
        &mut self,
        actor: Actor,
        credential: Credential,
        now: i64,
        presented: &str,
    ) -> Result<(), Denied> {
        // The sole mutation allowed before actor, clock and lock checks.
        self.observe(credential);
        if credential.binding != self.binding
            || !actor.enabled
            || actor.tenant_id != self.binding.tenant_id
            || actor.user_id != self.binding.user_id
            || now < 0
        {
            return Err(Denied);
        }
        let deadline = now.checked_add(self.backoff_seconds).ok_or(Denied)?;
        if now < self.last_seen || now < self.locked_until {
            return Err(Denied);
        }
        let key = self.key.as_ref().ok_or(Denied)?;
        let current = u64::try_from(now).map_err(|_| Denied)? / STEP_SECONDS;
        let matched = matching_step(key, self.policy, current, presented.as_bytes())?;
        if let Some(step) = matched.filter(|s| self.last_used_step.is_none_or(|last| *s > last)) {
            self.last_used_step = Some(step);
            self.last_seen = now;
            self.failures = 0;
            self.locked_until = 0;
            self.backoff_seconds = self.policy.initial_backoff_seconds;
            return Ok(());
        }

        // After the threshold, every further failure doubles the next delay
        // up to one day. Only a successful verification resets the budget.
        let failures = self.failures.checked_add(1).ok_or(Denied)?;
        if failures >= self.policy.failure_limit {
            let next = self.backoff_seconds.checked_mul(2).ok_or(Denied)?;
            self.backoff_seconds = next.min(MAX_BACKOFF_SECONDS);
            self.locked_until = deadline;
        }
        self.failures = failures.min(self.policy.failure_limit);
        self.last_seen = now;
        Err(Denied)
    }
}

fn matching_step(
    key: &hmac::Key,
    policy: Policy,
    current: u64,
    presented: &[u8],
) -> Result<Option<u64>, Denied> {
    let width = usize::from(policy.digits);
    if presented.len() != width {
        return Ok(None);
    }
    let skew = u64::from(policy.skew_steps);
    // Step zero has no predecessor.
    let first = current.saturating_sub(skew);
    let last = current.checked_add(skew).ok_or(Denied)?;
    let mut found = Choice::from(0);
    let mut matched = 0u64;
    for step in first..=last {
        let tag = hmac::sign(key, &step.to_be_bytes());
        let mac = tag.as_ref();
        let offset = usize::from(mac.last().ok_or(Denied)? & 0x0f);
        let bytes = mac
            .get(offset..)
            .and_then(|s| s.first_chunk::<4>())
            .ok_or(Denied)?;
        let mut value = u32::from_be_bytes(*bytes) & 0x7fff_ffff;
        let mut buffer = [0u8; 8];
        let expected = buffer.get_mut(..width).ok_or(Denied)?;
        for digit in expected.iter_mut().rev() {
            let remainder = u8::try_from(value % 10).map_err(|_| Denied)?;
            *digit = b'0'.checked_add(remainder).ok_or(Denied)?;
            value /= 10;
        }
        // Exact ASCII equality also rejects non-digits. Always scan every
        // eligible step and spend the highest match on adjacent collisions.
        let hit = presented.ct_eq(expected);
        matched = u64::conditional_select(&matched, &step, hit);
        found |= hit;
    }
    Ok(bool::from(found).then_some(matched))
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B, SHA-1 test seed.
    const SEED: &[u8] = b"12345678901234567890";
    const ACTOR: Actor = Actor {
        tenant_id: 1,
        user_id: 2,
        enabled: true,
    };
    const BINDING: Binding = Binding {
        tenant_id: 1,
        user_id: 2,
        credential_id: 3,
    };
    const LIVE: Credential = Credential {
        binding: BINDING,
        status: Status::Enabled,
    };

    fn guard(policy: Policy) -> TotpReplayWindowGuard {
        TotpReplayWindowGuard::new(LIVE, SEED, policy).unwrap()
    }

    #[test]
    fn rfc_6238_sha1_vectors_keep_leading_zeros_and_fixed_width() {
        let mut six = guard(Policy::default());
        let mut eight = guard(Policy {
            digits: 8,
            ..Policy::default()
        });
        for (now, short, long) in [
            (59, "287082", "94287082"),
            (1_111_111_109, "081804", "07081804"),
            (1_111_111_111, "050471", "14050471"),
            (1_234_567_890, "005924", "89005924"),
            (2_000_000_000, "279037", "69279037"),
            (20_000_000_000, "353130", "65353130"),
        ] {
            assert_eq!(six.verify(ACTOR, LIVE, now, long), Err(Denied));
            assert_eq!(eight.verify(ACTOR, LIVE, now, short), Err(Denied));
            assert_eq!(six.verify(ACTOR, LIVE, now, short), Ok(()));
            assert_eq!(eight.verify(ACTOR, LIVE, now, long), Ok(()));
        }
    }

    #[test]
    fn skew_never_unspends_a_counter_or_invents_negative_steps() {
        let mut g = guard(Policy::default());
        assert_eq!(g.verify(ACTOR, LIVE, 0, "755224"), Ok(()));
        assert_eq!(g.verify(ACTOR, LIVE, 0, "359152"), Err(Denied));
        assert_eq!(g.verify(ACTOR, LIVE, 29, "287082"), Ok(()));
        assert_eq!(g.verify(ACTOR, LIVE, 30, "287082"), Err(Denied));
        assert_eq!(g.verify(ACTOR, LIVE, 30, "755224"), Err(Denied));
        assert_eq!(g.verify(ACTOR, LIVE, 60, "287082"), Err(Denied));
        assert_eq!(g.last_used_step, Some(1));
        assert_eq!(g.failures, 3);
        assert_eq!(g.verify(ACTOR, LIVE, 60, "359152"), Ok(()));
        assert_eq!(g.last_used_step, Some(2));

        let mut lagging = guard(Policy::default());
        assert_eq!(lagging.verify(ACTOR, LIVE, 60, "755224"), Err(Denied));
        assert_eq!(lagging.verify(ACTOR, LIVE, 60, "287082"), Ok(()));
        assert_eq!(lagging.last_used_step, Some(1));

        let mut strict = guard(Policy {
            skew_steps: 0,
            ..Policy::default()
        });
        assert_eq!(strict.verify(ACTOR, LIVE, 59, "755224"), Err(Denied));
        assert_eq!(strict.verify(ACTOR, LIVE, 59, "359152"), Err(Denied));
        assert_eq!(strict.verify(ACTOR, LIVE, 59, "287082"), Ok(()));
    }

    #[test]
    fn invalid_enrollment_or_policy_is_never_repaired() {
        let p = Policy::default();
        for policy in [
            Policy { digits: 7, ..p },
            Policy { skew_steps: 2, ..p },
            Policy {
                failure_limit: 0,
                ..p
            },
            Policy {
                failure_limit: 6,
                ..p
            },
            Policy {
                initial_backoff_seconds: 0,
                ..p
            },
            Policy {
                initial_backoff_seconds: 86_401,
                ..p
            },
        ] {
            assert!(TotpReplayWindowGuard::new(LIVE, SEED, policy).is_err());
        }
        for secret in [&[][..], &[1; 15], &[0; 20], &[0; 64], &[1; 65]] {
            assert!(TotpReplayWindowGuard::new(LIVE, secret, p).is_err());
        }
        for binding in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                user_id: 0,
                ..BINDING
            },
            Binding {
                credential_id: 0,
                ..BINDING
            },
        ] {
            assert!(TotpReplayWindowGuard::new(Credential { binding, ..LIVE }, SEED, p).is_err());
        }
    }

    #[test]
    fn foreign_evidence_and_ineligible_actors_cannot_spend_or_disable() {
        let mut g = guard(Policy::default());
        for binding in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                user_id: 9,
                ..BINDING
            },
            Binding {
                credential_id: 9,
                ..BINDING
            },
        ] {
            for status in [Status::Enabled, Status::Disabled, Status::Revoked] {
                let other = Credential { binding, status };
                assert_eq!(g.verify(ACTOR, other, 59, "287082"), Err(Denied));
            }
        }
        for actor in [
            Actor {
                tenant_id: 9,
                ..ACTOR
            },
            Actor {
                user_id: 9,
                ..ACTOR
            },
            Actor {
                enabled: false,
                ..ACTOR
            },
        ] {
            assert_eq!(g.verify(actor, LIVE, 59, "287082"), Err(Denied));
        }
        assert_eq!(g.failures, 0);
        assert_eq!(g.last_seen, 0);
        assert_eq!(g.verify(ACTOR, LIVE, 59, "287082"), Ok(()));
    }

    #[test]
    fn terminal_evidence_wins_even_with_bad_clock_actor_or_active_lock() {
        for status in [Status::Disabled, Status::Revoked] {
            let terminal = Credential { status, ..LIVE };
            assert!(TotpReplayWindowGuard::new(terminal, SEED, Policy::default()).is_err());
            let mut active = guard(Policy::default());
            assert_eq!(active.verify(ACTOR, terminal, 59, "287082"), Err(Denied));
            assert_eq!(active.verify(ACTOR, LIVE, 60, "359152"), Err(Denied));
            assert_eq!(active.last_used_step, None);
            for now in [-1, 31, i64::MAX] {
                let mut g = guard(Policy {
                    failure_limit: 1,
                    initial_backoff_seconds: 10,
                    ..Policy::default()
                });
                assert_eq!(g.verify(ACTOR, LIVE, 30, ""), Err(Denied));
                let ineligible = Actor {
                    enabled: false,
                    ..ACTOR
                };
                assert_eq!(g.verify(ineligible, terminal, now, "287082"), Err(Denied));
                assert_eq!(g.verify(ACTOR, LIVE, 59, "287082"), Err(Denied));
                assert!(g.key.is_none());
            }
        }
    }

    #[test]
    fn invalid_time_and_rollback_are_side_effect_free() {
        let mut g = guard(Policy::default());
        assert_eq!(g.verify(ACTOR, LIVE, 30, "000000"), Err(Denied));
        for now in [-1, 29, i64::MAX - 899, i64::MAX] {
            assert_eq!(g.verify(ACTOR, LIVE, now, "287082"), Err(Denied));
        }
        assert_eq!(g.failures, 1);
        assert_eq!(g.last_seen, 30);
        assert_eq!(g.last_used_step, None);
        assert_eq!(g.verify(ACTOR, LIVE, 30, "287082"), Ok(()));
    }

    #[test]
    fn malformed_and_wrong_codes_share_the_default_lockout() {
        let mut g = guard(Policy::default());
        for code in ["", "28708\n", "28708x", " 287082", "287083"] {
            let denial = g.verify(ACTOR, LIVE, 30, code).unwrap_err();
            assert_eq!(format!("{denial:?}"), "Denied");
        }
        assert_eq!(g.locked_until, 930);
        assert_eq!(g.verify(ACTOR, LIVE, 59, "287082"), Err(Denied));
        assert_eq!(g.locked_until, 930);
        assert_eq!(g.last_used_step, None);
    }

    #[test]
    fn backoff_stays_bounded_across_repeated_lockouts() {
        let mut g = guard(Policy {
            failure_limit: 1,
            initial_backoff_seconds: 50_000,
            ..Policy::default()
        });
        assert_eq!(g.verify(ACTOR, LIVE, 0, ""), Err(Denied));
        assert_eq!(g.locked_until, 50_000);
        for _ in 0..300 {
            let now = g.locked_until;
            assert_eq!(g.verify(ACTOR, LIVE, now, ""), Err(Denied));
            assert_eq!(g.locked_until - now, 86_400);
            assert_eq!(g.failures, 1);
        }
    }

    #[test]
    fn lock_expires_at_deadline_doubles_on_failure_and_resets_on_success() {
        let mut g = guard(Policy {
            failure_limit: 2,
            initial_backoff_seconds: 5,
            ..Policy::default()
        });
        assert_eq!(g.verify(ACTOR, LIVE, 30, "287082"), Ok(()));
        for _ in 0..2 {
            assert_eq!(g.verify(ACTOR, LIVE, 30, "287082"), Err(Denied));
        }
        assert_eq!(g.locked_until, 35);
        assert_eq!(g.verify(ACTOR, LIVE, 34, "359152"), Err(Denied));
        assert_eq!(g.verify(ACTOR, LIVE, 35, "287082"), Err(Denied));
        assert_eq!(g.locked_until, 45);
        assert_eq!(g.verify(ACTOR, LIVE, 44, "359152"), Err(Denied));
        assert_eq!(g.verify(ACTOR, LIVE, 45, "359152"), Ok(()));
        assert_eq!(g.failures, 0);
        assert_eq!(g.locked_until, 0);
        assert_eq!(g.backoff_seconds, 5);
        assert_eq!(g.last_used_step, Some(2));
    }
}
