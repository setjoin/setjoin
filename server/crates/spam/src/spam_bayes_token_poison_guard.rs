//! Admission for one complete Bayesian training update, for either label.
//! Serialize a single budget per tenant and retain one guard per mailbox
//! generation. The host must preserve revocations and rate history across
//! restarts, supply trusted policy, ownership and time, and train only the
//! exact admitted batch once. This guard does not write the model.
#![forbid(unsafe_code)]

use crate::bayes_poison_rate_guard::{DAY_SECONDS, MAX_PER_USER};
use crate::bayes_token_budget_guard::{MAX_TOKENS, MAX_TOKEN_BYTES, MAX_TRAININGS};
use setjoin_mime::header_folding_abuse_guard::validate_unfolded_value;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub generation: u64,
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
    pub state: State,
    /// A corpus lock is independent of the owner's access state.
    pub locked: bool,
    pub policy: Policy,
}

/// Inclusive limits. A successful admission holds any tighter tenant limits.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_token_bytes: usize,
    pub max_tokens: usize,
    pub max_weight: f64,
    /// Rolling day limit applied independently to each owner and each mailbox.
    /// Must leave at least one tenant slot for another owner.
    pub max_per_owner: usize,
    pub max_per_tenant: usize,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if self.tenant_id != ceiling.tenant_id
            || !(1..=ceiling.max_token_bytes).contains(&self.max_token_bytes)
            || !(1..=ceiling.max_tokens).contains(&self.max_tokens)
            || !self.max_weight.is_finite()
            || self.max_weight <= 0.0
            || self.max_weight > ceiling.max_weight
            || !(1..=ceiling.max_per_owner).contains(&self.max_per_owner)
            || !(1..=ceiling.max_per_tenant).contains(&self.max_per_tenant)
            || self.max_per_owner >= self.max_per_tenant
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Token<'a> {
    pub text: &'a str,
    /// Normalized magnitude in [0, 1]. The feedback label supplies direction.
    pub weight: f64,
}

#[derive(Clone, Copy)]
pub struct Sample<'a> {
    /// Resolved from storage, including the stable local message ID.
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub message_id: i64,
    /// All decoded token occurrences before deduplication or removal of
    /// invisible characters. Bound extraction at the source as well.
    pub tokens: &'a [Token<'a>],
}

impl Sample<'_> {
    fn validate_tokens(self, policy: Policy) -> Result<(), Denial> {
        if self.tokens.is_empty() || self.tokens.len() > policy.max_tokens {
            return Err(Denial::InvalidTokenCount);
        }
        for token in self.tokens {
            // MIME rejects controls, bidi, fillers and variation selectors.
            // A token also forbids all whitespace, including horizontal tabs.
            if token.text.is_empty()
                || token.text.len() > policy.max_token_bytes
                || validate_unfolded_value(token.text).is_err()
                || token.text.chars().any(char::is_whitespace)
            {
                return Err(Denial::InvalidToken);
            }
            if !token.weight.is_finite()
                || token.weight.is_sign_negative()
                || token.weight > policy.max_weight
            {
                return Err(Denial::InvalidWeight);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Locked,
    Revoked,
    Quarantined,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidTokenCount,
    InvalidToken,
    InvalidWeight,
    Replay,
    OwnerLimit,
    TenantLimit,
    Allocation,
}

// Neither changing the label nor renewing a session refreshes a message.
struct Event {
    owner_id: i64,
    mailbox_id: i64,
    message_id: i64,
    expires_at: i64,
}

pub struct TenantBudget {
    held_floor: Policy,
    last_now: i64,
    recent: Vec<Event>,
}

impl TenantBudget {
    pub fn new(tenant_id: i64, ceiling: Policy) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(Policy {
            tenant_id,
            max_token_bytes: MAX_TOKEN_BYTES,
            max_tokens: MAX_TOKENS,
            max_weight: 1.0,
            max_per_owner: MAX_PER_USER,
            max_per_tenant: MAX_TRAININGS,
        })?;
        Ok(Self {
            held_floor: ceiling,
            last_now: 0,
            recent: Vec::new(),
        })
    }

    fn charge(
        &mut self,
        owner_id: i64,
        sample: Sample<'_>,
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        policy.validate(self.held_floor)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now.checked_add(DAY_SECONDS).ok_or(Denial::InvalidClock)?;

        // A fixed window and monotone clock keep expirations in insertion order.
        // Ignore expired slots until all fallible checks have succeeded.
        let expired = self.recent.partition_point(|e| e.expires_at <= now);
        let active = self.recent.iter().skip(expired);
        let mailbox = active.clone().filter(|e| e.mailbox_id == sample.mailbox_id);
        if mailbox.clone().any(|e| e.message_id == sample.message_id) {
            return Err(Denial::Replay);
        }
        if mailbox.count() >= policy.max_per_owner
            || active.clone().filter(|e| e.owner_id == owner_id).count() >= policy.max_per_owner
        {
            return Err(Denial::OwnerLimit);
        }
        if active.len() >= policy.max_per_tenant {
            return Err(Denial::TenantLimit);
        }
        sample.validate_tokens(policy)?;
        if expired == 0 {
            self.recent.try_reserve(1).map_err(|_| Denial::Allocation)?;
        } else {
            self.recent.retain(|e| e.expires_at > now);
        }
        self.recent.push(Event {
            owner_id,
            mailbox_id: sample.mailbox_id,
            message_id: sample.message_id,
            expires_at,
        });
        self.held_floor = policy;
        self.last_now = now;
        Ok(())
    }
}

/// Construct in the host that holds both sealed principals. A user principal
/// alone cannot attest mailbox ownership.
#[macro_export]
macro_rules! spam_bayes_token_poison_guard {
    ($binding:expr $(,)?) => {
        $crate::spam_bayes_token_poison_guard::SpamBayesTokenPoisonGuard::with_host(
            $binding,
            |user: &::setjoin_authz::principals::UserPrincipal,
             mailbox: &::setjoin_authz::principals::MailboxPrincipal,
             binding| {
                let tenant_id = binding.tenant_id;
                (user.domain_id() == Some(tenant_id)
                    && user.generation().0 == binding.generation
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
                    && mailbox.actor() == user.user()
                    && mailbox.mailbox().get() == binding.mailbox_id
                    && mailbox.generation() == user.generation()
                    && mailbox.impersonator().is_none()
                    && mailbox.agent_grant_id().is_none()
                    && mailbox.authority().is_owner())
                .then(|| user.user().get())
            },
        )
    };
}

pub struct SpamBayesTokenPoisonGuard<User, Mailbox> {
    binding: Binding,
    terminal: Option<Denial>,
    require_direct_user: fn(&User, &Mailbox, Binding) -> Option<i64>,
}

impl<User, Mailbox> SpamBayesTokenPoisonGuard<User, Mailbox> {
    /// Trusted adapter for the host macro. Never supply request-derived checks.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        require_direct_user: fn(&User, &Mailbox, Binding) -> Option<i64>,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.mailbox_id <= 0 || binding.generation == 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            terminal: None,
            require_direct_user,
        })
    }

    /// Feed authoritative changes even without a clock, actor or usable policy.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.locked {
            Denial::Locked
        } else {
            match live.state {
                State::Revoked => Denial::Revoked,
                State::Quarantined => return Err(Denial::Quarantined),
                State::Active => return Ok(()),
            }
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Charge one message using trusted Unix seconds. Only terminal evidence
    /// can change state on a refusal. No token text or weights are retained.
    pub fn admit(
        &mut self,
        budget: &mut TenantBudget,
        user: &User,
        mailbox: &Mailbox,
        live: Live,
        sample: Sample<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        if budget.held_floor.tenant_id != self.binding.tenant_id
            || sample.tenant_id != self.binding.tenant_id
            || sample.mailbox_id != self.binding.mailbox_id
            || sample.message_id <= 0
        {
            return Err(Denial::BindingMismatch);
        }
        let owner_id = (self.require_direct_user)(user, mailbox, self.binding)
            .filter(|&id| id > 0)
            .ok_or(Denial::Forbidden)?;
        budget.charge(owner_id, sample, live.policy, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        mailbox_id: 11,
        generation: 2,
    };
    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_token_bytes: 8,
        max_tokens: 2,
        max_weight: 1.0,
        max_per_owner: 2,
        max_per_tenant: 3,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        locked: false,
        policy: POLICY,
    };
    const TOKEN: Token<'static> = Token {
        text: "word",
        weight: 1.0,
    };
    const SAMPLE: Sample<'static> = Sample {
        tenant_id: 7,
        mailbox_id: 11,
        message_id: 1,
        tokens: &[TOKEN],
    };

    fn guard(binding: Binding) -> Result<SpamBayesTokenPoisonGuard<i64, Binding>, Denial> {
        SpamBayesTokenPoisonGuard::with_host(binding, |owner, mailbox, target| {
            (*mailbox == target).then_some(*owner)
        })
    }

    fn budget() -> Result<TenantBudget, Denial> {
        TenantBudget::new(BINDING.tenant_id, POLICY)
    }

    #[test]
    fn reject_bad_bindings_and_foreign_evidence_before_charging() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                mailbox_id: -1,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ] {
            assert!(matches!(guard(binding), Err(BindingMismatch)));
        }
        let mut g = guard(BINDING)?;
        let mut b = budget()?;
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                mailbox_id: 12,
                ..BINDING
            },
            Binding {
                generation: 3,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ] {
            assert_eq!(
                g.observe(Live {
                    binding,
                    locked: true,
                    ..LIVE
                }),
                Err(BindingMismatch)
            );
            assert_eq!(
                g.admit(&mut b, &1, &binding, LIVE, SAMPLE, -1),
                Err(Forbidden)
            );
        }
        for sample in [
            Sample {
                tenant_id: 8,
                ..SAMPLE
            },
            Sample {
                mailbox_id: 12,
                ..SAMPLE
            },
            Sample {
                message_id: 0,
                ..SAMPLE
            },
        ] {
            assert_eq!(
                g.admit(&mut b, &1, &BINDING, LIVE, sample, 1),
                Err(BindingMismatch)
            );
        }
        assert_eq!(
            g.admit(&mut b, &0, &BINDING, LIVE, SAMPLE, -1),
            Err(Forbidden)
        );
        assert!(b.recent.is_empty());
        g.admit(&mut b, &1, &BINDING, LIVE, SAMPLE, 0)
    }

    #[test]
    fn terminal_observation_is_clockless_but_quarantine_clears() -> Result<(), Denial> {
        let renewed = Binding {
            generation: 3,
            ..BINDING
        };
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        let mut b = budget()?;
        for (locked, state, reason) in [
            (true, State::Active, Locked),
            (true, State::Revoked, Locked),
            (false, State::Revoked, Revoked),
        ] {
            let mut g = guard(BINDING)?;
            let terminal = Live {
                state,
                locked,
                policy: Policy {
                    max_tokens: 0,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(
                g.admit(&mut b, &0, &renewed, terminal, SAMPLE, -1),
                Err(reason)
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
                g.admit(&mut b, &1, &BINDING, LIVE, SAMPLE, i64::MAX),
                Err(reason)
            );
            let mut observed = guard(BINDING)?;
            assert_eq!(observed.observe(terminal), Err(reason));
            assert_eq!(observed.observe(LIVE), Err(reason));
        }
        let mut g = guard(BINDING)?;
        assert_eq!(
            g.admit(&mut b, &1, &BINDING, quarantine, SAMPLE, 8),
            Err(Quarantined)
        );
        assert!(b.recent.is_empty());
        g.admit(&mut b, &1, &BINDING, LIVE, SAMPLE, 0)
    }

    #[test]
    fn count_occurrences_and_utf8_octets_and_reject_the_entire_batch() -> Result<(), Denial> {
        let mut g = guard(BINDING)?;
        let mut b = budget()?;
        for tokens in [&[][..], &[TOKEN; 3]] {
            let sample = Sample { tokens, ..SAMPLE };
            assert_eq!(
                g.admit(&mut b, &1, &BINDING, LIVE, sample, 1),
                Err(InvalidTokenCount)
            );
        }
        for text in ["", " ", "ééééa", "a@invalid.test"] {
            let sample = Sample {
                tokens: &[TOKEN, Token { text, ..TOKEN }],
                ..SAMPLE
            };
            let result = g.admit(&mut b, &1, &BINDING, LIVE, sample, 1);
            assert_eq!(result, Err(InvalidToken));
            assert_eq!(format!("{result:?}"), "Err(InvalidToken)");
        }
        let sample = Sample {
            tokens: &[Token {
                text: "éééé",
                ..TOKEN
            }; 2],
            ..SAMPLE
        };
        g.admit(&mut b, &1, &BINDING, LIVE, sample, 0)?;
        assert_eq!(b.recent.len(), 1);
        Ok(())
    }

    #[test]
    fn reject_invisible_stuffing_inside_visible_words() -> Result<(), Denial> {
        let mut g = guard(BINDING)?;
        let mut b = budget()?;
        let hidden = ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{200b}'..='\u{200f}')
            .chain('\u{202a}'..='\u{202e}')
            .chain('\u{2066}'..='\u{2069}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                ' ',
                '\u{a0}',
                '\u{ad}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{180e}',
                '\u{2007}',
                '\u{2028}',
                '\u{2029}',
                '\u{202f}',
                '\u{2060}',
                '\u{2800}',
                '\u{3000}',
                '\u{3164}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e0001}',
            ]);
        for c in hidden {
            let text = &format!("a{c}b");
            let sample = Sample {
                tokens: &[Token { text, ..TOKEN }],
                ..SAMPLE
            };
            assert_eq!(
                g.admit(&mut b, &1, &BINDING, LIVE, sample, 1),
                Err(InvalidToken)
            );
        }
        assert!(b.recent.is_empty());
        Ok(())
    }

    #[test]
    fn reject_configured_ceilings_outside_hard_limits() -> Result<(), Denial> {
        let limits = Policy {
            tenant_id: 7,
            max_token_bytes: MAX_TOKEN_BYTES,
            max_tokens: MAX_TOKENS,
            max_weight: 1.0,
            max_per_owner: MAX_PER_USER,
            max_per_tenant: MAX_TRAININGS,
        };
        TenantBudget::new(7, limits)?;
        for policy in [
            Policy {
                max_token_bytes: MAX_TOKEN_BYTES + 1,
                ..limits
            },
            Policy {
                max_tokens: MAX_TOKENS + 1,
                ..limits
            },
            Policy {
                max_weight: 0.0,
                ..limits
            },
            Policy {
                max_per_owner: MAX_PER_USER + 1,
                ..limits
            },
            Policy {
                max_per_tenant: MAX_TRAININGS + 1,
                ..limits
            },
        ] {
            assert!(matches!(TenantBudget::new(7, policy), Err(InvalidPolicy)));
        }
        Ok(())
    }

    #[test]
    fn reject_bad_weights_and_policies_without_pinning_limits() -> Result<(), Denial> {
        let mut g = guard(BINDING)?;
        let mut b = budget()?;
        for weight in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -1.0,
            -0.0,
            1.0_f64.next_up(),
        ] {
            let sample = Sample {
                tokens: &[TOKEN, Token { weight, ..TOKEN }],
                ..SAMPLE
            };
            assert_eq!(
                g.admit(&mut b, &1, &BINDING, LIVE, sample, 10),
                Err(InvalidWeight)
            );
            let policy = Policy {
                max_weight: weight,
                ..POLICY
            };
            assert!(matches!(TenantBudget::new(7, policy), Err(InvalidPolicy)));
            assert_eq!(
                g.admit(&mut b, &1, &BINDING, Live { policy, ..LIVE }, SAMPLE, 10),
                Err(InvalidPolicy)
            );
        }
        for policy in [
            Policy {
                tenant_id: 8,
                ..POLICY
            },
            Policy {
                max_token_bytes: 0,
                ..POLICY
            },
            Policy {
                max_token_bytes: 9,
                ..POLICY
            },
            Policy {
                max_tokens: 0,
                ..POLICY
            },
            Policy {
                max_tokens: 3,
                ..POLICY
            },
            Policy {
                max_per_owner: 0,
                ..POLICY
            },
            Policy {
                max_per_tenant: 2,
                ..POLICY
            },
            Policy {
                max_per_tenant: 4,
                ..POLICY
            },
        ] {
            let policy = Policy {
                max_weight: 0.5,
                ..policy
            };
            assert_eq!(
                g.admit(&mut b, &1, &BINDING, Live { policy, ..LIVE }, SAMPLE, 10),
                Err(InvalidPolicy)
            );
        }
        let strict = Live {
            policy: Policy {
                max_weight: 0.5,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            g.admit(&mut b, &1, &BINDING, strict, SAMPLE, 10),
            Err(InvalidWeight)
        );
        assert_eq!(b.last_now, 0);
        assert_eq!(b.held_floor.max_weight, 1.0);
        assert!(b.recent.is_empty());
        let sample = Sample {
            tokens: &[
                Token {
                    weight: 0.0,
                    ..TOKEN
                },
                Token {
                    weight: 0.5,
                    ..TOKEN
                },
            ],
            ..SAMPLE
        };
        g.admit(&mut b, &1, &BINDING, strict, sample, 0)?;
        assert_eq!(
            g.admit(&mut b, &1, &BINDING, LIVE, SAMPLE, 1),
            Err(InvalidPolicy)
        );
        Ok(())
    }

    #[test]
    fn failed_future_checks_cannot_expire_history_or_advance_the_clock() -> Result<(), Denial> {
        let mut g = guard(BINDING)?;
        let mut b = budget()?;
        g.admit(&mut b, &1, &BINDING, LIVE, SAMPLE, 5)?;
        let strict = Live {
            policy: Policy {
                max_tokens: 1,
                ..POLICY
            },
            ..LIVE
        };
        for now in [-1, 4, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.admit(&mut b, &1, &BINDING, strict, SAMPLE, now),
                Err(InvalidClock)
            );
        }
        let invalid = Sample {
            tokens: &[],
            ..SAMPLE
        };
        assert_eq!(
            g.admit(&mut b, &1, &BINDING, strict, invalid, DAY_SECONDS + 5),
            Err(InvalidTokenCount)
        );
        assert_eq!(b.last_now, 5);
        assert_eq!(g.admit(&mut b, &1, &BINDING, LIVE, SAMPLE, 5), Err(Replay));
        Ok(())
    }

    fn submit(
        b: &mut TenantBudget,
        binding: Binding,
        owner: i64,
        message_id: i64,
        now: i64,
    ) -> Result<(), Denial> {
        let sample = Sample {
            tenant_id: binding.tenant_id,
            mailbox_id: binding.mailbox_id,
            message_id,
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
        guard(binding)?.admit(b, &owner, &binding, live, sample, now)
    }

    #[test]
    fn replay_is_local_and_day_limits_survive_generation_changes() -> Result<(), Denial> {
        let mut b = budget()?;
        let renewed = Binding {
            generation: 3,
            ..BINDING
        };
        let second = Binding {
            mailbox_id: 12,
            ..BINDING
        };
        submit(&mut b, BINDING, 1, 1, 0)?;
        assert_eq!(submit(&mut b, renewed, 1, 1, 1), Err(Replay));
        submit(&mut b, renewed, 1, 2, 2)?;
        assert_eq!(submit(&mut b, second, 1, 1, 3), Err(OwnerLimit));
        assert_eq!(submit(&mut b, renewed, 2, 3, 3), Err(OwnerLimit));
        submit(&mut b, second, 2, 1, 4)?;
        assert_eq!(
            submit(&mut b, second, 2, 2, DAY_SECONDS - 1),
            Err(TenantLimit)
        );
        assert_eq!(submit(&mut b, renewed, 1, 1, DAY_SECONDS - 1), Err(Replay));
        submit(&mut b, renewed, 1, 1, DAY_SECONDS)?;
        assert_eq!(b.recent.len(), POLICY.max_per_tenant);
        assert_eq!(submit(&mut b, second, 2, 1, DAY_SECONDS), Err(Replay));
        submit(&mut b, second, 2, 2, DAY_SECONDS + 2)?;
        submit(&mut b, second, 2, 1, DAY_SECONDS * 3)?;
        assert_eq!(b.recent.len(), 1);
        Ok(())
    }

    #[test]
    fn tenant_history_is_isolated() -> Result<(), Denial> {
        let mut a = budget()?;
        let other = Binding {
            tenant_id: 8,
            ..BINDING
        };
        let mut b = TenantBudget::new(
            8,
            Policy {
                tenant_id: 8,
                ..POLICY
            },
        )?;
        submit(&mut a, BINDING, 1, 1, 10)?;
        assert_eq!(submit(&mut a, other, 1, 1, 0), Err(BindingMismatch));
        submit(&mut b, other, 1, 1, 0)?;
        assert_eq!(submit(&mut a, BINDING, 1, 1, 10), Err(Replay));
        Ok(())
    }
}
