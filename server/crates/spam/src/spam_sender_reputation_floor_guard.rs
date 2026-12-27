//! Keep one serialized budget per tenant policy generation and one guard per
//! sender binding. Restore both from authoritative state before reuse. Use a
//! tenant-keyed digest of the canonical sender, never a raw address, IP or
//! domain. Supply local scanner outcomes, policy and Unix seconds independently
//! of mail. On any error stop processing. Never expose membership or scores.
//!
//! Lower penalty means better reputation. A quiet window forgets old samples.
//! An allowlist can suppress only this ordinary signal. Always enforce the
//! returned minimum disposition alongside all other delivery checks.
#![forbid(unsafe_code)]

pub use crate::header_score_cap_guard::{Floor, MAX_RULE_WEIGHT as MAX_SCORE};

pub const MAX_BUCKETS_PER_TENANT: usize = 4096;
pub const MAX_BUCKETS_PER_USER: usize = 256;
pub const MAX_ALLOWLIST_ENTRIES: usize = 4096;
pub const MAX_WINDOW_SECONDS: i64 = 365 * 86_400;
pub const MAX_IMPROVEMENT: f64 = 1.0;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

type Digest = [u8; 32];
type SameDigest = fn(Digest, Digest) -> bool;

#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    pub sender_hash: Digest,
    /// Tenant reputation epoch, independent of the actor's session generation.
    pub generation: u64,
}

impl Binding {
    /// The only textual input is a canonical lowercase hex digest. No
    /// trimming, Unicode normalization, invisible characters or separators.
    pub fn from_hex(tenant_id: i64, hash: &str, generation: u64) -> Result<Self, Denial> {
        if tenant_id <= 0
            || generation == 0
            || hash.len() != 64
            || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Denial::InvalidBinding);
        }
        let mut sender_hash = [0; 32];
        let (pairs, _) = hash.as_bytes().as_chunks::<2>();
        for (byte, pair) in sender_hash.iter_mut().zip(pairs) {
            let digits = std::str::from_utf8(pair).map_err(|_| Denial::InvalidBinding)?;
            *byte = u8::from_str_radix(digits, 16).map_err(|_| Denial::InvalidBinding)?;
        }
        if sender_hash.iter().fold(0, |acc, byte| acc | byte) == 0 {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            sender_hash,
            generation,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Policy {
    pub max_allowlist_entries: usize,
    /// Fixed for the generation. Both grants and idle scores expire at this age.
    pub window_seconds: i64,
    pub cooldown_seconds: i64,
    pub max_improvement: f64,
}

impl Policy {
    fn validate(self, held: Self) -> Result<(), Denial> {
        if !(1..=MAX_ALLOWLIST_ENTRIES).contains(&self.max_allowlist_entries)
            || self.max_allowlist_entries > held.max_allowlist_entries
            || !(1..=MAX_WINDOW_SECONDS).contains(&self.window_seconds)
            || self.window_seconds != held.window_seconds
            || !(1..=self.window_seconds).contains(&self.cooldown_seconds)
            || self.cooldown_seconds < held.cooldown_seconds
            || !self.max_improvement.is_finite()
            || self.max_improvement <= 0.0
            || self.max_improvement > MAX_IMPROVEMENT
            || self.max_improvement > held.max_improvement
        {
            return Err(Denial::InvalidPolicy);
        }
        // Expiry must never permit a faster recovery than steady improvement.
        let steps = self
            .window_seconds
            .checked_div(self.cooldown_seconds)
            .ok_or(Denial::InvalidPolicy)?;
        if (steps as f64) * self.max_improvement < MAX_SCORE {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub policy: Policy,
    pub state: State,
}

/// Enforced findings for this message. Missing evidence must stop scoring.
#[derive(Clone, Copy)]
pub struct Sample {
    pub score: f64,
    pub dmarc: Floor,
    pub malware: Floor,
    pub phish: Floor,
}

#[must_use = "enforce the minimum disposition even for an allowlisted sender"]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Verdict {
    pub score: f64,
    pub floor: Floor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Revoked,
    Quarantined,
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidScore,
    AllowlistFull,
    Capacity,
}

struct Grant {
    hash: Digest,
    expires_at: i64,
}

struct Bucket {
    hash: Digest,
    owner: i64,
    score: f64,
    changed_at: i64,
    expires_at: i64,
}

impl Bucket {
    fn update(
        &mut self,
        proposed: f64,
        policy: Policy,
        now: i64,
        expires_at: i64,
    ) -> Result<f64, Denial> {
        let elapsed = now
            .checked_sub(self.changed_at)
            .ok_or(Denial::InvalidTime)?;
        // Deterioration is immediate. Neither retries nor missed intervals
        // bank extra improvements. Unchanged scores do not restart cooldown.
        let next = if proposed >= self.score {
            proposed
        } else if elapsed < policy.cooldown_seconds {
            self.score
        } else {
            proposed.max(self.score - policy.max_improvement)
        };
        if next != self.score {
            self.changed_at = now;
            self.score = next;
        }
        self.expires_at = expires_at;
        Ok(next)
    }
}

pub struct TenantBudget {
    tenant_id: i64,
    generation: u64,
    held_floor: Policy,
    last_now: i64,
    grants: Vec<Grant>,
    scores: Vec<Bucket>,
}

impl TenantBudget {
    pub fn new(tenant_id: i64, generation: u64, policy: Policy) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == 0 {
            return Err(Denial::InvalidBinding);
        }
        policy.validate(policy)?;
        Ok(Self {
            tenant_id,
            generation,
            held_floor: policy,
            last_now: 0,
            grants: Vec::new(),
            scores: Vec::new(),
        })
    }

    fn expiry(&self, policy: Policy, now: i64) -> Result<i64, Denial> {
        policy.validate(self.held_floor)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        now.checked_add(policy.window_seconds)
            .ok_or(Denial::InvalidTime)
    }

    fn commit(&mut self, policy: Policy, now: i64) {
        self.grants.retain(|g| g.expires_at > now);
        self.scores.retain(|s| s.expires_at > now);
        self.last_now = now;
        self.held_floor = policy;
    }
}

/// Construct in the mail-security host with sealed principals and the
/// workspace sha2 0.10 (digest's mac feature enabled by hmac).
#[macro_export]
macro_rules! spam_sender_reputation_floor_guard {
    ($binding:expr $(,)?) => {
        $crate::spam_sender_reputation_floor_guard::SenderReputationFloorGuard::with_host(
            $binding,
            |user: &::setjoin_authz::principals::UserPrincipal, tenant_id| {
                let id = user.user().get();
                (user.domain_id() == Some(tenant_id)
                    && id > 0
                    && user.generation().0 != 0
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none())
                .then_some(id)
            },
            |user: &::setjoin_authz::principals::UserPrincipal,
             admin: &::setjoin_authz::principals::AdminPrincipal,
             tenant| {
                // PERM_CLASSES assigns security.write exclusively to security.
                let expected = "security";
                let admin_scope = admin.enforced_domain_scope();
                let roles = admin.role_group_ids().len();
                let classes = admin.sod_enforced().then(|| admin.active_sod_classes());
                if admin.actor() != user.user()
                    || admin.generation() != user.generation()
                    || admin_scope.is_some_and(|id| id != tenant)
                    || roles == 0
                    || !admin.is_unconfined()
                    || classes.is_none()
                    || classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
                    || admin.has_permission("users.impersonate")
                    || !admin.has_permission("security.write")
                {
                    return false;
                }
                (roles == 1 && admin_scope.is_some()) || admin.global_any(&["security.write"])
            },
            |left, right| {
                use ::sha2::{digest::CtOutput, Sha256};
                CtOutput::<Sha256>::new(left.into()) == CtOutput::new(right.into())
            },
        )
    };
}

pub struct SenderReputationFloorGuard<User, Admin> {
    binding: Binding,
    revoked: bool,
    require_direct_user: fn(&User, i64) -> Option<i64>,
    security_writer: fn(&User, &Admin, i64) -> bool,
    same_digest: SameDigest,
}

impl<User, Admin> SenderReputationFloorGuard<User, Admin> {
    /// Trusted adapter hook for the host macro. No request-supplied callbacks.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        require_direct_user: fn(&User, i64) -> Option<i64>,
        security_writer: fn(&User, &Admin, i64) -> bool,
        same_digest: SameDigest,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == 0
            || same_digest(binding.sender_hash, [0; 32])
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            revoked: false,
            require_direct_user,
            security_writer,
            same_digest,
        })
    }

    /// Observe every authority change, even without a clock, slot or user.
    /// A scanner floor applies only to its message. Revocation lasts for the binding.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding.tenant_id != self.binding.tenant_id
            || live.binding.generation != self.binding.generation
            || !(self.same_digest)(live.binding.sender_hash, self.binding.sender_hash)
        {
            return Err(Denial::InvalidBinding);
        }
        if self.revoked {
            return Err(Denial::Revoked);
        }
        match live.state {
            State::Active => Ok(()),
            State::Quarantined => Err(Denial::Quarantined),
            State::Revoked => {
                self.revoked = true;
                Err(Denial::Revoked)
            }
        }
    }

    fn authorize(&mut self, budget: &TenantBudget, user: &User, live: Live) -> Result<i64, Denial> {
        let observation = self.observe(live);
        if budget.tenant_id != self.binding.tenant_id
            || budget.generation != self.binding.generation
        {
            return Err(Denial::InvalidBinding);
        }
        if matches!(observation, Err(Denial::Revoked)) {
            return Err(Denial::Revoked);
        }
        let user_id = (self.require_direct_user)(user, budget.tenant_id)
            .filter(|id| *id > 0)
            .ok_or(Denial::Forbidden)?;
        observation?;
        Ok(user_id)
    }

    /// Add or renew for one window, or remove immediately. Duplicate grants
    /// consume a single slot. No edit changes the underlying reputation.
    pub fn set_allowlisted(
        &mut self,
        budget: &mut TenantBudget,
        user: &User,
        admin: &Admin,
        live: Live,
        enabled: bool,
        now: i64,
    ) -> Result<(), Denial> {
        self.authorize(budget, user, live)?;
        if !(self.security_writer)(user, admin, budget.tenant_id) {
            return Err(Denial::Forbidden);
        }
        let expires_at = budget.expiry(live.policy, now)?;
        let hash = self.binding.sender_hash;
        let keep = |g: &Grant| g.expires_at > now && !(self.same_digest)(g.hash, hash);
        let retained = budget.grants.iter().filter(|g| keep(g)).count();
        let total = retained
            .checked_add(usize::from(enabled))
            .ok_or(Denial::Capacity)?;
        // A tighter limit may require multiple removals. Keep refusing
        // ordinary scoring and new grants until the list fits.
        if enabled && total > live.policy.max_allowlist_entries {
            return Err(Denial::AllowlistFull);
        }
        if total > budget.grants.len() {
            budget.grants.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        budget.grants.retain(keep);
        if enabled {
            budget.grants.push(Grant { hash, expires_at });
        }
        budget.commit(live.policy, now);
        Ok(())
    }

    /// Charge a new sender to its first recipient. All recipients share the
    /// same history. A hard verdict cannot earn reputation or use a grant.
    pub fn evaluate(
        &mut self,
        budget: &mut TenantBudget,
        user: &User,
        live: Live,
        sample: Sample,
        now: i64,
    ) -> Result<Verdict, Denial> {
        let owner = self.authorize(budget, user, live)?;
        let expires_at = budget.expiry(live.policy, now)?;
        if !sample.score.is_finite() || sample.score.is_sign_negative() || sample.score > MAX_SCORE
        {
            return Err(Denial::InvalidScore);
        }
        let floor = sample.dmarc.max(sample.malware).max(sample.phish);
        if floor != Floor::Clear {
            budget.commit(live.policy, now);
            return Ok(Verdict {
                score: MAX_SCORE,
                floor,
            });
        }
        let hash = self.binding.sender_hash;
        let mut active = budget.grants.iter().filter(|g| g.expires_at > now);
        if active.clone().count() > live.policy.max_allowlist_entries {
            return Err(Denial::AllowlistFull);
        }
        let allowed = active.any(|g| (self.same_digest)(g.hash, hash));
        let score = if let Some(bucket) = budget
            .scores
            .iter_mut()
            .find(|s| s.expires_at > now && (self.same_digest)(s.hash, hash))
        {
            bucket.update(sample.score, live.policy, now, expires_at)?
        } else {
            let current = budget.scores.iter().filter(|s| s.expires_at > now);
            let count = current.clone().count();
            if count >= MAX_BUCKETS_PER_TENANT
                || current.filter(|s| s.owner == owner).count() >= MAX_BUCKETS_PER_USER
            {
                return Err(Denial::Capacity);
            }
            if count == budget.scores.len() {
                budget.scores.try_reserve(1).map_err(|_| Denial::Capacity)?;
            }
            budget.scores.retain(|s| s.expires_at > now);
            budget.scores.push(Bucket {
                hash,
                owner,
                score: sample.score,
                changed_at: now,
                expires_at,
            });
            sample.score
        };
        budget.commit(live.policy, now);
        Ok(Verdict {
            score: if allowed { 0.0 } else { score },
            floor,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Floor::{Clear, Quarantine, Reject};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        generation: 2,
        sender_hash: [1; 32],
    };
    const OTHER: Binding = Binding {
        sender_hash: [2; 32],
        ..BINDING
    };
    const POLICY: Policy = Policy {
        max_allowlist_entries: 1,
        window_seconds: 600,
        cooldown_seconds: 10,
        max_improvement: 1.0,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        policy: POLICY,
        state: State::Active,
    };
    const CLEAN: Sample = Sample {
        score: 0.0,
        dmarc: Clear,
        malware: Clear,
        phish: Clear,
    };

    // Stand-ins for the host's sealed principal checks and digest comparison.
    type Guard = SenderReputationFloorGuard<i64, bool>;

    fn guard(binding: Binding) -> Result<Guard, Denial> {
        Guard::with_host(
            binding,
            |&id, tenant| (tenant == 7 && id > 0).then_some(id),
            |_, &writer, _| writer,
            |a, b| a == b,
        )
    }

    fn budget() -> Result<TenantBudget, Denial> {
        TenantBudget::new(7, 2, POLICY)
    }

    fn score(g: &mut Guard, b: &mut TenantBudget, points: f64, now: i64) -> Result<f64, Denial> {
        let live = Live {
            binding: g.binding,
            ..LIVE
        };
        g.evaluate(
            b,
            &1,
            live,
            Sample {
                score: points,
                ..CLEAN
            },
            now,
        )
        .map(|v| v.score)
    }

    #[test]
    fn canonical_hash_only_and_fixed_denials() -> Result<(), Denial> {
        let hash = "01".repeat(32);
        let parsed = Binding::from_hex(7, &hash, 2)?;
        guard(parsed)?.observe(LIVE)?;
        let bad = |s: &str| {
            let err = Binding::from_hex(7, s, 2).err();
            assert_eq!(err, Some(InvalidBinding));
            assert_eq!(format!("{err:?}"), "Some(InvalidBinding)");
        };
        for raw in [
            "",
            "private@example.test",
            "192.0.2.4",
            "example.test",
            &"0".repeat(64),
            &"f".repeat(63),
            &"f".repeat(65),
            &"A".repeat(64),
            &"g".repeat(64),
        ] {
            bad(raw);
        }
        for ch in [
            ' ',
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            // Preserve the exact byte length so the alphabet check must reject it.
            bad(&format!("{}{ch}", "f".repeat(64 - ch.len_utf8())));
        }
        Ok(())
    }

    #[test]
    fn check_binding_before_latch_and_latch_before_every_other_check() -> Result<(), Denial> {
        let mut g = guard(BINDING)?;
        let mut b = budget()?;
        let revoked = Live {
            state: State::Revoked,
            policy: Policy {
                window_seconds: 0,
                ..POLICY
            },
            ..LIVE
        };
        let wrong = [
            OTHER,
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: 3,
                ..BINDING
            },
        ];
        for binding in wrong {
            assert_eq!(g.observe(Live { binding, ..revoked }), Err(InvalidBinding));
        }
        let transient = Live {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(g.observe(transient), Err(Quarantined));
        g.observe(LIVE)?;
        assert_eq!(g.evaluate(&mut b, &0, revoked, CLEAN, -1), Err(Revoked));
        for binding in wrong {
            assert_eq!(g.observe(Live { binding, ..LIVE }), Err(InvalidBinding));
        }
        assert_eq!(
            g.set_allowlisted(&mut b, &0, &false, transient, true, i64::MAX),
            Err(Revoked)
        );
        assert_eq!(score(&mut g, &mut b, 0.0, 1), Err(Revoked));
        assert!(b.scores.is_empty() && b.grants.is_empty());
        assert_eq!(b.last_now, 0);
        assert_eq!(score(&mut guard(OTHER)?, &mut b, 1.0, 1), Ok(1.0));
        Ok(())
    }

    #[test]
    fn invalid_bindings_and_ineligible_actors_cannot_create_state() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
            Binding {
                sender_hash: [0; 32],
                ..BINDING
            },
        ] {
            assert!(matches!(guard(binding), Err(InvalidBinding)));
        }
        assert!(matches!(
            TenantBudget::new(7, 0, POLICY),
            Err(InvalidBinding)
        ));
        assert!(matches!(
            TenantBudget::new(-1, 2, POLICY),
            Err(InvalidBinding)
        ));
        let mut g = guard(BINDING)?;
        for mut b in [
            TenantBudget::new(8, 2, POLICY)?,
            TenantBudget::new(7, 3, POLICY)?,
        ] {
            assert_eq!(score(&mut g, &mut b, 1.0, 1), Err(InvalidBinding));
        }
        let mut b = budget()?;
        assert_eq!(g.evaluate(&mut b, &0, LIVE, CLEAN, 1), Err(Forbidden));
        assert_eq!(
            g.set_allowlisted(&mut b, &0, &true, LIVE, true, 1),
            Err(Forbidden)
        );
        assert_eq!(
            g.set_allowlisted(&mut b, &1, &false, LIVE, true, 1),
            Err(Forbidden)
        );
        assert!(b.grants.is_empty() && b.scores.is_empty());
        assert_eq!(b.last_now, 0);
        Ok(())
    }

    #[test]
    fn all_hard_floor_combinations_dominate_allowlist_without_training() -> Result<(), Denial> {
        let mut g = guard(BINDING)?;
        let mut b = budget()?;
        assert_eq!(score(&mut g, &mut b, 8.0, 0), Ok(8.0));
        g.set_allowlisted(&mut b, &1, &true, LIVE, true, 1)?;
        for dmarc in [Clear, Quarantine, Reject] {
            for malware in [Clear, Quarantine, Reject] {
                for phish in [Clear, Quarantine, Reject] {
                    let sample = Sample {
                        dmarc,
                        malware,
                        phish,
                        score: 0.0,
                    };
                    let floors = [dmarc, malware, phish];
                    let floor = if floors.contains(&Reject) {
                        Reject
                    } else if floors.contains(&Quarantine) {
                        Quarantine
                    } else {
                        continue;
                    };
                    assert_eq!(
                        g.evaluate(&mut b, &1, LIVE, sample, 20),
                        Ok(Verdict {
                            score: MAX_SCORE,
                            floor
                        })
                    );
                }
            }
        }
        assert_eq!(b.scores.first().map(|s| s.score), Some(8.0));
        assert_eq!(score(&mut g, &mut b, 9.0, 20), Ok(0.0));
        g.set_allowlisted(&mut b, &1, &true, LIVE, false, 21)?;
        assert_eq!(score(&mut g, &mut b, 0.0, 21), Ok(9.0));
        Ok(())
    }

    #[test]
    fn no_banked_steps_retry_spikes_or_recipient_reset() -> Result<(), Denial> {
        let mut g = guard(BINDING)?;
        let mut b = budget()?;
        assert_eq!(score(&mut g, &mut b, MAX_SCORE, 0), Ok(MAX_SCORE));
        for now in [0, 1, 9, 9] {
            assert_eq!(score(&mut g, &mut b, 0.0, now), Ok(MAX_SCORE));
        }
        assert_eq!(score(&mut g, &mut b, 0.0, 10), Ok(14.0));
        assert_eq!(g.evaluate(&mut b, &2, LIVE, CLEAN, 10)?.score, 14.0);
        assert_eq!(score(&mut g, &mut b, 0.0, 510), Ok(13.0));
        assert_eq!(score(&mut g, &mut b, 0.0, 510), Ok(13.0));
        assert_eq!(score(&mut g, &mut b, 14.5, 511), Ok(14.5));
        assert_eq!(score(&mut g, &mut b, 0.0, 520), Ok(14.5));
        assert_eq!(score(&mut g, &mut b, 14.25, 521), Ok(14.25));
        assert_eq!(score(&mut g, &mut b, 0.0, 1121)?.to_bits(), 0);
        assert_eq!(b.scores.len(), 1);
        Ok(())
    }

    #[test]
    fn reject_bad_numbers_even_when_allowlisted_and_do_not_advance_time() -> Result<(), Denial> {
        let mut g = guard(BINDING)?;
        let mut b = budget()?;
        g.set_allowlisted(&mut b, &1, &true, LIVE, true, 5)?;
        for bad in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -0.0,
            -f64::MIN_POSITIVE,
            -1.0,
            MAX_SCORE.next_up(),
        ] {
            assert_eq!(score(&mut g, &mut b, bad, 900), Err(InvalidScore));
            assert_eq!(score(&mut g, &mut b, bad, 6), Err(InvalidScore));
        }
        for now in [i64::MIN, -1, 4, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(score(&mut g, &mut b, 1.0, now), Err(InvalidTime));
            assert_eq!(
                g.set_allowlisted(&mut b, &1, &true, LIVE, false, now),
                Err(InvalidTime)
            );
        }
        assert_eq!(b.last_now, 5);
        assert_eq!(b.grants.len(), 1);
        assert!(b.scores.is_empty());
        assert_eq!(score(&mut g, &mut b, MAX_SCORE, 5), Ok(0.0));
        Ok(())
    }

    #[test]
    fn policy_bounds_are_strict_and_only_success_pins_a_tighter_policy() -> Result<(), Denial> {
        let mut g = guard(BINDING)?;
        let mut b = budget()?;
        let mut reject = |policy| {
            let live = Live { policy, ..LIVE };
            assert_eq!(g.evaluate(&mut b, &1, live, CLEAN, 500), Err(InvalidPolicy));
            assert_eq!(
                g.set_allowlisted(&mut b, &1, &true, live, true, 500),
                Err(InvalidPolicy)
            );
        };
        for max_improvement in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -0.0,
            0.0,
            -1.0,
            0.01,
            MAX_IMPROVEMENT.next_up(),
        ] {
            reject(Policy {
                max_improvement,
                ..POLICY
            });
        }
        for max_allowlist_entries in [0, 2, MAX_ALLOWLIST_ENTRIES + 1, usize::MAX] {
            reject(Policy {
                max_allowlist_entries,
                ..POLICY
            });
        }
        for window_seconds in [-1, 0, 149, 599, MAX_WINDOW_SECONDS + 1, i64::MAX] {
            reject(Policy {
                window_seconds,
                ..POLICY
            });
        }
        for cooldown_seconds in [-1, 0, 9, 41, i64::MAX] {
            reject(Policy {
                cooldown_seconds,
                ..POLICY
            });
        }
        let max = Policy {
            max_allowlist_entries: MAX_ALLOWLIST_ENTRIES,
            window_seconds: MAX_WINDOW_SECONDS,
            ..POLICY
        };
        TenantBudget::new(7, 2, max)?;
        for invalid in [
            Policy {
                max_allowlist_entries: MAX_ALLOWLIST_ENTRIES + 1,
                ..max
            },
            Policy {
                window_seconds: MAX_WINDOW_SECONDS + 1,
                ..max
            },
        ] {
            assert!(matches!(
                TenantBudget::new(7, 2, invalid),
                Err(InvalidPolicy)
            ));
        }
        let policy = Policy {
            cooldown_seconds: 20,
            max_improvement: 0.5,
            ..POLICY
        };
        let strict = Live { policy, ..LIVE };
        assert_eq!(
            g.evaluate(&mut b, &1, strict, CLEAN, i64::MAX),
            Err(InvalidTime)
        );
        assert_eq!(b.held_floor, POLICY);
        assert_eq!(b.last_now, 0);
        assert_eq!(score(&mut g, &mut b, 5.0, 1), Ok(5.0));
        assert_eq!(g.evaluate(&mut b, &1, strict, CLEAN, 20)?.score, 5.0);
        assert_eq!(score(&mut g, &mut b, 0.0, 900), Err(InvalidPolicy));
        assert_eq!(g.evaluate(&mut b, &1, strict, CLEAN, 21)?.score, 4.5);
        Ok(())
    }

    #[test]
    fn renewals_do_not_duplicate_and_expiry_reclaims_without_early_eviction() -> Result<(), Denial>
    {
        let mut g = guard(BINDING)?;
        let mut other = guard(OTHER)?;
        let mut b = budget()?;
        let second = Live {
            binding: OTHER,
            ..LIVE
        };
        for now in [0, 10] {
            g.set_allowlisted(&mut b, &1, &true, LIVE, true, now)?;
        }
        assert_eq!(b.grants.len(), 1);
        assert_eq!(
            other.set_allowlisted(&mut b, &1, &true, second, true, 609),
            Err(AllowlistFull)
        );
        assert_eq!(b.last_now, 10);
        assert_eq!(score(&mut other, &mut b, 7.0, 11), Ok(7.0));
        assert_eq!(score(&mut g, &mut b, 7.0, 609), Ok(0.0));
        other.set_allowlisted(&mut b, &1, &true, second, true, 610)?;
        assert_eq!(b.grants.len(), 1);
        assert_eq!(score(&mut g, &mut b, 7.0, 610), Ok(7.0));
        assert_eq!(score(&mut other, &mut b, 7.0, 610), Ok(0.0));
        assert_eq!(score(&mut other, &mut b, 7.0, 1210), Ok(7.0));
        assert!(b.grants.is_empty());
        assert_eq!(b.scores.len(), 1);
        Ok(())
    }

    #[test]
    fn tighter_allowlist_allows_removals_and_preserves_hard_floors() -> Result<(), Denial> {
        let original = Policy {
            max_allowlist_entries: 3,
            ..POLICY
        };
        let mut b = TenantBudget::new(7, 2, original)?;
        for byte in 1..=3 {
            let binding = Binding {
                sender_hash: [byte; 32],
                ..BINDING
            };
            let live = Live {
                binding,
                policy: original,
                ..LIVE
            };
            guard(binding)?.set_allowlisted(&mut b, &1, &true, live, true, 0)?;
        }
        let mut g = guard(BINDING)?;
        assert_eq!(score(&mut g, &mut b, 1.0, 20), Err(AllowlistFull));
        assert_eq!(b.last_now, 0);
        let hard = Sample {
            phish: Reject,
            ..CLEAN
        };
        assert_eq!(g.evaluate(&mut b, &1, LIVE, hard, 1)?.floor, Reject);
        assert_eq!(
            g.set_allowlisted(&mut b, &1, &true, LIVE, true, 2),
            Err(AllowlistFull)
        );
        g.set_allowlisted(&mut b, &1, &true, LIVE, false, 2)?;
        assert_eq!(score(&mut g, &mut b, 1.0, 3), Err(AllowlistFull));
        let second = Live {
            binding: OTHER,
            ..LIVE
        };
        guard(OTHER)?.set_allowlisted(&mut b, &1, &true, second, false, 3)?;
        assert_eq!(score(&mut g, &mut b, 1.0, 3), Ok(1.0));
        assert_eq!(b.grants.len(), 1);
        Ok(())
    }

    #[test]
    fn full_owner_and_tenant_buckets_still_allow_revocation() -> Result<(), Denial> {
        let mut b = budget()?;
        let mut g = guard(BINDING)?;
        for index in 1..=MAX_BUCKETS_PER_TENANT {
            let mut hash = [0; 32];
            hash.get_mut(..size_of::<usize>())
                .ok_or(Capacity)?
                .copy_from_slice(&index.to_le_bytes());
            let owner = ((index - 1) / MAX_BUCKETS_PER_USER + 1) as i64;
            b.scores.push(Bucket {
                hash,
                owner,
                score: 5.0,
                changed_at: 0,
                expires_at: 600,
            });
            if index == MAX_BUCKETS_PER_USER {
                assert_eq!(score(&mut g, &mut b, 1.0, 5), Err(Capacity));
            }
        }
        assert_eq!(g.evaluate(&mut b, &99, LIVE, CLEAN, 599), Err(Capacity));
        assert_eq!(b.last_now, 0);
        assert_eq!(b.scores.len(), MAX_BUCKETS_PER_TENANT);
        let revoked = Live {
            state: State::Revoked,
            ..LIVE
        };
        assert_eq!(
            g.set_allowlisted(&mut b, &0, &false, revoked, true, -1),
            Err(Revoked)
        );
        assert_eq!(score(&mut guard(OTHER)?, &mut b, 4.0, 600), Ok(4.0));
        assert_eq!(b.scores.len(), 1);
        assert_eq!(score(&mut g, &mut b, 1.0, 601), Err(Revoked));
        Ok(())
    }

    #[test]
    fn authz_and_binding_precede_policy_clock_and_quarantine_oracles() -> Result<(), Denial> {
        let mut g = guard(BINDING)?;
        let mut b = budget()?;
        let bad_policy = Live {
            policy: Policy {
                max_allowlist_entries: 0,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            g.set_allowlisted(&mut b, &1, &false, bad_policy, true, -1),
            Err(Forbidden)
        );
        let quarantined = Live {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(
            g.evaluate(&mut b, &0, quarantined, CLEAN, 0),
            Err(Forbidden)
        );
        let mut wrong_budget = TenantBudget::new(8, 2, POLICY)?;
        let revoked = Live {
            state: State::Revoked,
            ..LIVE
        };
        assert_eq!(
            g.evaluate(&mut wrong_budget, &1, revoked, CLEAN, 0),
            Err(InvalidBinding)
        );
        assert_eq!(g.evaluate(&mut b, &1, LIVE, CLEAN, 0), Err(Revoked));
        Ok(())
    }
}
