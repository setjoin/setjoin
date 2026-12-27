//! Preflight for owner feedback. Keep one serialized budget per tenant across
//! all sessions, and one guard per authoritative user generation. Retain the
//! guard until the generation can no longer be presented. The host owns
//! durable revocations, quotas and replay checks across processes and restarts.
//!
//! Resolve ownership, role weight, policy and features independently of the
//! request. Train only the checked sample, once, after successful admission.
//! This process-local guard neither updates the model nor refunds failed writes.
#![forbid(unsafe_code)]

pub use crate::bayes_token_budget_guard::Feedback;
use crate::bayes_token_budget_guard::{MAX_TOKENS, MAX_TRAININGS};

pub const DAY_SECONDS: i64 = 86_400;
pub const MAX_PER_USER: usize = 256;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: i64,
    pub generation: u64,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Suspended,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_per_user: usize,
    pub max_per_tenant: usize,
    pub max_tokens: usize,
    /// Maximum occurrences of any one feature before deduplication.
    pub max_repetitions: usize,
    /// Minimum normalized weight for an eligible role, inclusive. A successful
    /// admission pins this minimum across all users of the tenant budget.
    pub min_role_weight: f64,
}

impl Policy {
    fn validate(self, ceiling: Self, held_floor: f64) -> Result<(), Denial> {
        if self.tenant_id != ceiling.tenant_id
            || !(1..=ceiling.max_per_tenant).contains(&self.max_per_tenant)
            || !(1..=ceiling.max_per_user).contains(&self.max_per_user)
            || self.max_per_user > self.max_per_tenant
            || !(1..=ceiling.max_tokens).contains(&self.max_tokens)
            || !(1..=ceiling.max_repetitions).contains(&self.max_repetitions)
            || self.max_repetitions > self.max_tokens
            || !valid_weight(self.min_role_weight)
            || self.min_role_weight < held_floor
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

fn valid_weight(weight: f64) -> bool {
    weight.is_finite() && weight > 0.0 && weight <= 1.0
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
    /// From the current role assignment for this binding.
    pub role_weight: f64,
}

#[derive(Clone, Copy)]
pub struct Sample<'a> {
    pub tenant_id: i64,
    pub owner_id: i64,
    /// Stable storage identity, independent of the sender's Message-ID header.
    pub message_id: i64,
    pub feedback: Feedback,
    /// Complete, locally keyed feature stream before deduplication. Zero is
    /// reserved for missing evidence. Never pass raw text or log these IDs.
    pub token_ids: &'a [u64],
}

impl Sample<'_> {
    fn check_tokens(self, policy: Policy) -> Result<(), Denial> {
        if self.token_ids.is_empty()
            || self.token_ids.len() > policy.max_tokens
            || self.token_ids.contains(&0)
        {
            return Err(Denial::InvalidTokens);
        }
        let mut ids = Vec::new();
        ids.try_reserve(self.token_ids.len())
            .map_err(|_| Denial::Allocation)?;
        ids.extend_from_slice(self.token_ids);
        ids.sort_unstable();
        if ids
            .chunk_by(|a, b| a == b)
            .any(|run| run.len() > policy.max_repetitions)
        {
            return Err(Denial::TokenPoison);
        }
        Ok(())
    }
}

#[must_use]
pub struct Admission {
    pub feedback: Feedback,
    pub weight: f64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    Revoked,
    Suspended,
    Quarantined,
    InvalidClock,
    InvalidPolicy,
    InvalidWeight,
    InvalidTokens,
    TokenPoison,
    Duplicate,
    UserLimit,
    TenantLimit,
    Allocation,
}

// Deliberately omit generation and label. Changing either cannot renew a
// sample or reset a user's quota. An admission is also its own replay fence.
struct Event {
    user_id: i64,
    message_id: i64,
    expires_at: i64,
}

pub struct TenantBudget {
    ceiling: Policy,
    held_floor: f64,
    last_now: i64,
    recent: Vec<Event>,
}

impl TenantBudget {
    pub fn new(tenant_id: i64, ceiling: Policy) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        let limits = Policy {
            tenant_id,
            max_per_user: MAX_PER_USER,
            max_per_tenant: MAX_TRAININGS,
            max_tokens: MAX_TOKENS,
            max_repetitions: MAX_TOKENS,
            min_role_weight: 0.0,
        };
        ceiling.validate(limits, limits.min_role_weight)?;
        Ok(Self {
            ceiling,
            held_floor: ceiling.min_role_weight,
            last_now: 0,
            recent: Vec::new(),
        })
    }

    fn charge(&mut self, sample: Sample<'_>, live: Live, now: i64) -> Result<(), Denial> {
        let expires_at = now
            .checked_add(DAY_SECONDS)
            .filter(|_| (self.last_now..=MAX_UNIX_SECONDS).contains(&now))
            .ok_or(Denial::InvalidClock)?;
        let policy = live.policy;
        policy.validate(self.ceiling, self.held_floor)?;
        if !valid_weight(live.role_weight) || live.role_weight < policy.min_role_weight {
            return Err(Denial::InvalidWeight);
        }

        // Expiry order is admission order. Ignore expired events during checks
        // but reclaim only when committing the corresponding clock advance.
        let expired = self.recent.partition_point(|e| e.expires_at <= now);
        let active = self.recent.iter().skip(expired);
        let mine = active.clone().filter(|e| e.user_id == sample.owner_id);
        if mine.clone().any(|e| e.message_id == sample.message_id) {
            return Err(Denial::Duplicate);
        }
        if mine.count() >= policy.max_per_user {
            return Err(Denial::UserLimit);
        }
        if active.len() >= policy.max_per_tenant {
            return Err(Denial::TenantLimit);
        }
        sample.check_tokens(policy)?;
        if expired == 0 {
            self.recent.try_reserve(1).map_err(|_| Denial::Allocation)?;
        } else {
            self.recent.retain(|e| e.expires_at > now);
        }
        self.recent.push(Event {
            user_id: sample.owner_id,
            message_id: sample.message_id,
            expires_at,
        });
        self.last_now = now;
        self.held_floor = policy.min_role_weight;
        Ok(())
    }
}

/// Construct in the host that owns the sealed authz principal.
#[macro_export]
macro_rules! spam_bayes_poison_rate_guard {
    ($binding:expr $(,)?) => {
        $crate::bayes_poison_rate_guard::BayesPoisonRateGuard::with_host(
            $binding,
            |user: &::setjoin_authz::principals::UserPrincipal, binding| {
                let tenant_id = binding.tenant_id;
                user.domain_id() == Some(tenant_id)
                    && user.user().get() == binding.user_id
                    && user.generation().0 == binding.generation
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
            },
        )
    };
}

pub struct BayesPoisonRateGuard<User> {
    binding: Binding,
    require_direct_user: fn(&User, Binding) -> bool,
    terminal: Option<Denial>,
}

impl<User> BayesPoisonRateGuard<User> {
    /// Trusted adapter for the host macro. Never select it from request data.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        require_direct_user: fn(&User, Binding) -> bool,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.user_id <= 0 || binding.generation == 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            require_direct_user,
            terminal: None,
        })
    }

    /// Observe authoritative state even when the actor, policy or clock is
    /// unavailable. A terminal denial needs no tenant slot or allocation.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match live.state {
            State::Active => return Ok(()),
            State::Quarantined => return Err(Denial::Quarantined),
            State::Revoked => Denial::Revoked,
            State::Suspended => Denial::Suspended,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Charge both labels against the same rolling day in trusted Unix seconds.
    pub fn admit(
        &mut self,
        budget: &mut TenantBudget,
        user: &User,
        live: Live,
        sample: Sample<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.observe(live)?;
        if budget.ceiling.tenant_id != self.binding.tenant_id
            || sample.tenant_id != self.binding.tenant_id
            || sample.owner_id != self.binding.user_id
            || sample.message_id <= 0
        {
            return Err(Denial::BindingMismatch);
        }
        if !(self.require_direct_user)(user, self.binding) {
            return Err(Denial::Forbidden);
        }
        budget.charge(sample, live, now)?;
        Ok(Admission {
            feedback: sample.feedback,
            weight: live.role_weight,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Feedback::{Ham, Spam};

    const OWNER: Binding = Binding {
        tenant_id: 7,
        user_id: 11,
        generation: 2,
    };
    const POLICY: Policy = Policy {
        tenant_id: OWNER.tenant_id,
        max_per_user: 2,
        max_per_tenant: 3,
        max_tokens: 4,
        max_repetitions: 2,
        min_role_weight: 0.25,
    };
    const LIVE: Live = Live {
        binding: OWNER,
        state: State::Active,
        policy: POLICY,
        role_weight: 0.5,
    };
    const SAMPLE: Sample<'static> = Sample {
        tenant_id: OWNER.tenant_id,
        owner_id: OWNER.user_id,
        message_id: 17,
        feedback: Ham,
        token_ids: &[1, 2, 1, 2],
    };

    // The host projects only direct, sealed principals to a matching binding.
    fn guard(binding: Binding) -> Result<BayesPoisonRateGuard<Binding>, Denial> {
        BayesPoisonRateGuard::with_host(binding, |actor, target| *actor == target)
    }

    fn budget() -> Result<TenantBudget, Denial> {
        TenantBudget::new(OWNER.tenant_id, POLICY)
    }

    fn submit(
        budget: &mut TenantBudget,
        binding: Binding,
        message_id: i64,
        feedback: Feedback,
        now: i64,
    ) -> Result<(), Denial> {
        let sample = Sample {
            tenant_id: binding.tenant_id,
            owner_id: binding.user_id,
            message_id,
            feedback,
            ..SAMPLE
        };
        let live = Live {
            binding,
            policy: Policy {
                tenant_id: binding.tenant_id,
                ..POLICY
            },
            ..LIVE
        };
        guard(binding)?
            .admit(budget, &binding, live, sample, now)
            .map(drop)
    }

    #[test]
    fn binding_and_ownership_precede_rate_lookups() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..OWNER
            },
            Binding {
                user_id: -1,
                ..OWNER
            },
            Binding {
                generation: 0,
                ..OWNER
            },
        ] {
            assert!(matches!(guard(binding), Err(BindingMismatch)));
        }
        let mut g = guard(OWNER)?;
        let mut b = budget()?;
        for other in [
            Binding {
                tenant_id: 8,
                ..OWNER
            },
            Binding {
                user_id: 12,
                ..OWNER
            },
            Binding {
                generation: 3,
                ..OWNER
            },
            Binding {
                generation: 0,
                ..OWNER
            },
        ] {
            let foreign = Live {
                binding: other,
                state: State::Revoked,
                ..LIVE
            };
            assert_eq!(g.observe(foreign), Err(BindingMismatch));
            assert_eq!(
                g.admit(&mut b, &other, LIVE, SAMPLE, -1).err(),
                Some(Forbidden)
            );
        }
        for sample in [
            Sample {
                tenant_id: 8,
                ..SAMPLE
            },
            Sample {
                owner_id: 12,
                ..SAMPLE
            },
            Sample {
                message_id: 0,
                ..SAMPLE
            },
        ] {
            assert_eq!(
                g.admit(&mut b, &OWNER, LIVE, sample, 1).err(),
                Some(BindingMismatch)
            );
        }
        assert!(b.recent.is_empty());
        let admission = g.admit(&mut b, &OWNER, LIVE, SAMPLE, 0)?;
        assert!(matches!(admission.feedback, Ham));
        assert_eq!(admission.weight, LIVE.role_weight);
        Ok(())
    }

    #[test]
    fn terminal_evidence_is_clockless_and_scoped_to_one_generation() -> Result<(), Denial> {
        let renewed = Binding {
            generation: 3,
            ..OWNER
        };
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        for (state, reason) in [(State::Revoked, Revoked), (State::Suspended, Suspended)] {
            let mut g = guard(OWNER)?;
            let mut b = budget()?;
            let terminal = Live {
                state,
                policy: Policy {
                    max_per_user: 0,
                    ..POLICY
                },
                role_weight: f64::NAN,
                ..LIVE
            };
            assert_eq!(
                g.admit(&mut b, &renewed, terminal, SAMPLE, -1).err(),
                Some(reason)
            );
            assert_eq!(
                g.observe(Live {
                    binding: renewed,
                    ..LIVE
                }),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(quarantine), Err(reason));
            assert_eq!(
                g.admit(&mut b, &OWNER, LIVE, SAMPLE, i64::MAX).err(),
                Some(reason)
            );
            assert_eq!(g.admit(&mut b, &OWNER, LIVE, SAMPLE, 1).err(), Some(reason));
            let mut fresh = guard(OWNER)?;
            assert_eq!(fresh.observe(terminal), Err(reason));
            assert_eq!(fresh.observe(LIVE), Err(reason));
            submit(&mut b, renewed, SAMPLE.message_id, Spam, 0)?;
        }
        let mut g = guard(OWNER)?;
        let mut b = budget()?;
        assert_eq!(
            g.admit(&mut b, &OWNER, quarantine, SAMPLE, 5).err(),
            Some(Quarantined)
        );
        g.admit(&mut b, &OWNER, LIVE, SAMPLE, 0).map(drop)
    }

    #[test]
    fn both_labels_share_replay_and_rate_history_across_generations() -> Result<(), Denial> {
        let mut b = budget()?;
        let renewed = Binding {
            generation: 3,
            ..OWNER
        };
        let other = Binding {
            user_id: 12,
            ..OWNER
        };
        submit(&mut b, OWNER, 1, Ham, 0)?;
        for label in [Ham, Spam, Ham] {
            assert_eq!(submit(&mut b, renewed, 1, label, 1), Err(Duplicate));
        }
        submit(&mut b, renewed, 2, Spam, 2)?;
        assert_eq!(submit(&mut b, OWNER, 3, Ham, 3), Err(UserLimit));
        submit(&mut b, other, 1, Spam, 4)?;
        assert_eq!(
            submit(&mut b, other, 2, Ham, DAY_SECONDS - 1),
            Err(TenantLimit)
        );
        assert_eq!(submit(&mut b, other, 1, Ham, DAY_SECONDS), Err(Duplicate));
        submit(&mut b, renewed, 1, Spam, DAY_SECONDS)?;
        assert_eq!(b.recent.len(), POLICY.max_per_tenant);
        assert_eq!(submit(&mut b, OWNER, 1, Ham, DAY_SECONDS), Err(Duplicate));
        submit(&mut b, other, 2, Ham, DAY_SECONDS + 2)?;
        submit(&mut b, OWNER, 1, Ham, DAY_SECONDS * 3)?;
        assert_eq!(b.recent.len(), 1);
        Ok(())
    }

    #[test]
    fn tenant_budgets_do_not_share_events_or_time() -> Result<(), Denial> {
        let second = Binding {
            tenant_id: 8,
            ..OWNER
        };
        let mut a = budget()?;
        let mut b = TenantBudget::new(
            8,
            Policy {
                tenant_id: 8,
                ..POLICY
            },
        )?;
        submit(&mut a, OWNER, 1, Spam, 10)?;
        assert_eq!(submit(&mut a, second, 1, Ham, 0), Err(BindingMismatch));
        submit(&mut b, second, 1, Ham, 0)?;
        assert_eq!(submit(&mut a, OWNER, 1, Ham, 10), Err(Duplicate));
        Ok(())
    }

    #[test]
    fn no_clamping_or_clock_and_floor_changes_on_bad_policy() -> Result<(), Denial> {
        let mut g = guard(OWNER)?;
        let mut b = budget()?;
        for policy in [
            Policy {
                tenant_id: 8,
                ..POLICY
            },
            Policy {
                max_per_user: 0,
                ..POLICY
            },
            Policy {
                max_per_user: MAX_PER_USER + 1,
                max_per_tenant: MAX_TRAININGS,
                ..POLICY
            },
            Policy {
                max_per_tenant: 0,
                ..POLICY
            },
            Policy {
                max_per_tenant: MAX_TRAININGS + 1,
                ..POLICY
            },
            Policy {
                max_per_tenant: 1,
                ..POLICY
            },
            Policy {
                max_tokens: 0,
                ..POLICY
            },
            Policy {
                max_tokens: MAX_TOKENS + 1,
                ..POLICY
            },
            Policy {
                max_repetitions: 0,
                ..POLICY
            },
            Policy {
                max_repetitions: 5,
                ..POLICY
            },
        ] {
            assert!(matches!(TenantBudget::new(7, policy), Err(InvalidPolicy)));
        }
        for policy in [
            Policy {
                tenant_id: 8,
                ..POLICY
            },
            Policy {
                max_per_user: 3,
                ..POLICY
            },
            Policy {
                max_per_tenant: 4,
                ..POLICY
            },
            Policy {
                max_tokens: 5,
                ..POLICY
            },
            Policy {
                max_repetitions: 3,
                ..POLICY
            },
        ] {
            let policy = Policy {
                min_role_weight: 1.0,
                ..policy
            };
            let live = Live {
                policy,
                role_weight: 1.0,
                ..LIVE
            };
            assert_eq!(
                g.admit(&mut b, &OWNER, live, SAMPLE, 99).err(),
                Some(InvalidPolicy)
            );
        }
        assert_eq!(b.held_floor, POLICY.min_role_weight);
        assert_eq!(b.last_now, 0);
        assert!(b.recent.is_empty());
        g.admit(&mut b, &OWNER, LIVE, SAMPLE, 0).map(drop)
    }

    #[test]
    fn tighter_live_limits_reject_without_pinning_the_floor_or_clock() -> Result<(), Denial> {
        let mut b = budget()?;
        submit(&mut b, OWNER, 1, Spam, 0)?;
        let other = Binding {
            user_id: 12,
            ..OWNER
        };
        for (binding, reason) in [(OWNER, UserLimit), (other, TenantLimit)] {
            let policy = Policy {
                max_per_user: 1,
                max_per_tenant: 1,
                min_role_weight: 0.5,
                ..POLICY
            };
            let live = Live {
                binding,
                policy,
                ..LIVE
            };
            let sample = Sample {
                owner_id: binding.user_id,
                ..SAMPLE
            };
            let result = guard(binding)?.admit(&mut b, &binding, live, sample, 10);
            assert_eq!(result.err(), Some(reason));
        }
        assert_eq!(b.recent.len(), 1);
        submit(&mut b, OWNER, SAMPLE.message_id, Ham, 1)
    }

    #[test]
    fn normalized_role_weight_must_meet_the_held_floor() -> Result<(), Denial> {
        let mut g = guard(OWNER)?;
        let mut b = budget()?;
        for weight in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -1.0,
            -0.0,
            0.0,
            0.24,
            1.01,
        ] {
            let policy = Policy {
                min_role_weight: weight,
                ..POLICY
            };
            let live = Live { policy, ..LIVE };
            assert_eq!(
                g.admit(&mut b, &OWNER, live, SAMPLE, 1).err(),
                Some(InvalidPolicy)
            );
            let live = Live {
                role_weight: weight,
                ..LIVE
            };
            assert_eq!(
                g.admit(&mut b, &OWNER, live, SAMPLE, 1).err(),
                Some(InvalidWeight)
            );
        }
        let policy = Policy {
            min_role_weight: 0.5,
            ..POLICY
        };
        let strict = Live { policy, ..LIVE };
        let _first = g.admit(&mut b, &OWNER, strict, SAMPLE, 0)?;
        let other = Sample {
            message_id: 18,
            feedback: Spam,
            ..SAMPLE
        };
        assert_eq!(
            g.admit(&mut b, &OWNER, LIVE, other, 2).err(),
            Some(InvalidPolicy)
        );
        let full = Live {
            role_weight: 1.0,
            ..strict
        };
        let second = g.admit(&mut b, &OWNER, full, other, 1)?;
        assert!(matches!(second.feedback, Spam));
        assert_eq!(second.weight, 1.0);
        Ok(())
    }

    #[test]
    fn clock_errors_and_token_poison_cannot_expire_a_replay_fence() -> Result<(), Denial> {
        let mut g = guard(OWNER)?;
        let mut b = budget()?;
        submit(&mut b, OWNER, 1, Ham, 5)?;
        for now in [-1, 4, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.admit(&mut b, &OWNER, LIVE, SAMPLE, now).err(),
                Some(InvalidClock)
            );
        }
        let strict = Live {
            policy: Policy {
                min_role_weight: 0.5,
                ..POLICY
            },
            ..LIVE
        };
        for (token_ids, reason) in [
            (&[][..], InvalidTokens),
            (&[1, 0, 3], InvalidTokens),
            (&[1, 2, 3, 4, 5], InvalidTokens),
            (&[13, 7, 13, 13], TokenPoison),
        ] {
            let sample = Sample {
                token_ids,
                ..SAMPLE
            };
            let err = g
                .admit(&mut b, &OWNER, strict, sample, DAY_SECONDS + 5)
                .err();
            assert_eq!(err, Some(reason));
            assert!(matches!(
                format!("{err:?}").as_str(),
                "Some(InvalidTokens)" | "Some(TokenPoison)"
            ));
        }
        assert_eq!(b.last_now, 5);
        assert_eq!(b.held_floor, POLICY.min_role_weight);
        assert_eq!(submit(&mut b, OWNER, 1, Spam, 5), Err(Duplicate));
        g.admit(&mut b, &OWNER, LIVE, SAMPLE, 5).map(drop)
    }
}
