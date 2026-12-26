//! In-memory Bayes feedback for decoded mail. Keep one serialized guard per
//! verified tenant across requests. Recreating it loses both learning and rate
//! history. This state is independent of the persisted per-user FTRL format.
//!
//! Supply live principal and grant facts from the authorization layer and
//! resolved message ownership from storage. Never deserialize them from a
//! feedback request. Only aggregate log odds and content-free errors leave
//! the guard. Do not expose scoring as a public token membership oracle.
#![forbid(unsafe_code)]

use std::{
    collections::HashMap,
    hash::{BuildHasher, RandomState},
};

pub const MAX_MESSAGE_BYTES: usize = 1 << 20;
pub const MAX_SUBJECT_BYTES: usize = 998 - "Subject: ".len();
pub const MAX_TOKENS: usize = 4096;
pub const MAX_TOKEN_BYTES: usize = 256;
pub const MAX_LEARNED_TOKENS: usize = 65_536;
pub const MAX_TRAININGS: usize = 4096;
pub const MAX_WINDOW_SECONDS: i64 = 86_400;

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_tokens: usize,
    pub max_token_bytes: usize,
    pub max_learned_tokens: usize,
    pub window_seconds: i64,
    pub max_per_tenant: usize,
    pub max_per_actor: usize,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_TOKENS).contains(&self.max_tokens)
            || !(1..=MAX_TOKEN_BYTES).contains(&self.max_token_bytes)
            || !(1..=MAX_LEARNED_TOKENS).contains(&self.max_learned_tokens)
            || !(1..=MAX_WINDOW_SECONDS).contains(&self.window_seconds)
            || !(1..=MAX_TRAININGS).contains(&self.max_per_tenant)
            || !(1..=self.max_per_tenant).contains(&self.max_per_actor)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Message<'a> {
    pub tenant_id: i64,
    pub owner_id: i64,
    /// Already decoded and unfolded. Use an empty string for an absent field.
    pub subject: &'a str,
    pub body: &'a str,
}

#[derive(Clone, Copy)]
pub struct Actor<'a> {
    pub tenant_id: i64,
    pub user_id: i64,
    pub generation: u64,
    pub active: bool,
    pub guest: bool,
    pub impersonated: bool,
    pub agent: bool,
    pub grant: Option<TrainingGrant<'a>>,
}

/// Fresh authorization for this feedback. Only provide Admin after checking
/// live reach to this owner, including domain and OU restrictions.
#[derive(Clone, Copy)]
pub enum TrainingGrant<'a> {
    Owner,
    Admin {
        actor_id: i64,
        generation: u64,
        tenant_id: i64,
        owner_id: i64,
        permission: &'a str,
        sod_enforced: bool,
        active_class: Option<&'a str>,
    },
}

impl Actor<'_> {
    fn require_direct_user(self, message: Message<'_>) -> Result<(), Denial> {
        if self.tenant_id != message.tenant_id
            || self.user_id <= 0
            || self.generation == 0
            || !self.active
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        match self.grant {
            Some(TrainingGrant::Owner) if self.user_id == message.owner_id => Ok(()),
            Some(TrainingGrant::Admin {
                actor_id,
                generation,
                tenant_id,
                owner_id,
                permission: "security.write",
                sod_enforced,
                active_class,
            }) if actor_id == self.user_id
                && generation == self.generation
                && tenant_id == message.tenant_id
                && owner_id == message.owner_id
                && (!sod_enforced || active_class == Some("security")) =>
            {
                Ok(())
            }
            _ => Err(Denial::Forbidden),
        }
    }
}

#[derive(Clone, Copy)]
pub enum Feedback {
    Ham,
    Spam,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    Forbidden,
    InvalidTime,
    RateLimited,
    MessageTooLarge,
    InvalidSubject,
    NoTokens,
    TooManyTokens,
    TokenTooLong,
    TableFull,
    Overflow,
    NonFinite,
    Allocation,
}

#[derive(Clone, Copy, Default)]
struct Counts {
    spam: u32,
    ham: u32,
}

impl Counts {
    fn record(&mut self, feedback: Feedback) -> Result<(), Denial> {
        let counter = match feedback {
            Feedback::Ham => &mut self.ham,
            Feedback::Spam => &mut self.spam,
        };
        *counter = counter.checked_add(1).ok_or(Denial::Overflow)?;
        Ok(())
    }

    // Each sample either contains a word or does not. Add one observation
    // of each outcome per class so a missing class never divides by zero.
    fn log_likelihood_ratio(self, samples: Self) -> f64 {
        let spam = (f64::from(self.spam) + 1.0) / (f64::from(samples.spam) + 2.0);
        let ham = (f64::from(self.ham) + 1.0) / (f64::from(samples.ham) + 2.0);
        (spam / ham).ln()
    }
}

struct Training {
    actor_id: i64,
    expires: i64,
}

pub struct BayesGuard {
    tenant_id: i64,
    policy: Policy,
    token_key: RandomState,
    samples: Counts,
    learned: HashMap<u64, Counts>,
    recent: Vec<Training>,
}

impl BayesGuard {
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        policy.validate()?;
        Ok(Self {
            tenant_id,
            policy,
            token_key: RandomState::new(),
            samples: Counts::default(),
            learned: HashMap::new(),
            recent: Vec::new(),
        })
    }

    fn check_scope(&self, message: Message<'_>) -> Result<(), Denial> {
        if message.tenant_id != self.tenant_id || message.owner_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    // Count every alphanumeric run against the budget before deduplicating.
    // Both source and lowercase UTF-8 must fit. Only keyed IDs survive the call.
    fn tokenize(&self, message: Message<'_>) -> Result<Vec<u64>, Denial> {
        let bytes = message
            .subject
            .len()
            .checked_add(message.body.len())
            .ok_or(Denial::Overflow)?;
        if bytes > MAX_MESSAGE_BYTES {
            return Err(Denial::MessageTooLarge);
        }
        if message.subject.len() > MAX_SUBJECT_BYTES
            || message.subject.chars().any(invalid_header_char)
        {
            return Err(Denial::InvalidSubject);
        }

        let mut ids = Vec::new();
        ids.try_reserve(self.policy.max_tokens.min(bytes))
            .map_err(|_| Denial::Allocation)?;
        let mut normalized = String::new();
        let limit = self.policy.max_token_bytes;
        normalized
            .try_reserve(limit)
            .map_err(|_| Denial::Allocation)?;
        for field in [message.subject, message.body] {
            for word in field
                .split(|c: char| !c.is_alphanumeric())
                .filter(|w| !w.is_empty())
            {
                if ids.len() >= self.policy.max_tokens {
                    return Err(Denial::TooManyTokens);
                }
                if word.len() > limit {
                    return Err(Denial::TokenTooLong);
                }
                normalized.clear();
                for c in word.chars().flat_map(char::to_lowercase) {
                    if normalized
                        .len()
                        .checked_add(c.len_utf8())
                        .ok_or(Denial::Overflow)?
                        > limit
                    {
                        return Err(Denial::TokenTooLong);
                    }
                    normalized.push(c);
                }
                ids.push(
                    self.token_key
                        .hash_one((self.tenant_id, normalized.as_str())),
                );
            }
        }
        if ids.is_empty() {
            return Err(Denial::NoTokens);
        }
        ids.sort_unstable();
        ids.dedup();
        Ok(ids)
    }

    /// Add one smoothed log ratio per distinct known word. Unknown words
    /// contribute zero. The caller supplies the tenant's finite prior log odds.
    pub fn score(&self, message: Message<'_>, prior_log_odds: f64) -> Result<f64, Denial> {
        self.check_scope(message)?;
        let mut odds = finite(prior_log_odds)?;
        for id in self.tokenize(message)? {
            if let Some(counts) = self.learned.get(&id) {
                odds = finite(odds + counts.log_likelihood_ratio(self.samples))?;
            }
        }
        Ok(odds)
    }

    fn check_rate(&self, actor_id: i64, now: i64) -> Result<Training, Denial> {
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        let expires = now
            .checked_add(self.policy.window_seconds)
            .ok_or(Denial::Overflow)?;
        // The policy is immutable, so expiration order is admission order.
        if self
            .recent
            .last()
            .is_some_and(|last| last.expires > expires)
        {
            return Err(Denial::InvalidTime);
        }
        let expired = self.recent.partition_point(|event| event.expires <= now);
        let live = self.recent.get(expired..).ok_or(Denial::Overflow)?;
        if live.len() >= self.policy.max_per_tenant
            || live
                .iter()
                .filter(|event| event.actor_id == actor_id)
                .count()
                >= self.policy.max_per_actor
        {
            return Err(Denial::RateLimited);
        }
        Ok(Training { actor_id, expires })
    }

    /// Both labels and all sessions consume the same rolling quotas. Use a
    /// trusted clock in seconds. Refusals leave counts and rate history intact.
    pub fn train(
        &mut self,
        actor: Actor<'_>,
        message: Message<'_>,
        feedback: Feedback,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_scope(message)?;
        actor.require_direct_user(message)?;
        let event = self.check_rate(actor.user_id, now)?;
        let mut samples = self.samples;
        samples.record(feedback)?;
        let ids = self.tokenize(message)?;
        let mut updates = Vec::new();
        updates
            .try_reserve(ids.len())
            .map_err(|_| Denial::Allocation)?;
        let mut additional = 0usize;
        for id in ids {
            let mut counts = match self.learned.get(&id) {
                Some(counts) => *counts,
                None => {
                    additional = additional.checked_add(1).ok_or(Denial::Overflow)?;
                    Counts::default()
                }
            };
            counts.record(feedback)?;
            updates.push((id, counts));
        }
        if self
            .learned
            .len()
            .checked_add(additional)
            .ok_or(Denial::Overflow)?
            > self.policy.max_learned_tokens
        {
            return Err(Denial::TableFull);
        }

        // Reserve before committing. Expired slots can be reused without growth.
        if self
            .recent
            .first()
            .is_none_or(|oldest| oldest.expires > now)
        {
            self.recent.try_reserve(1).map_err(|_| Denial::Allocation)?;
        }
        self.learned
            .try_reserve(additional)
            .map_err(|_| Denial::Allocation)?;
        for (id, counts) in updates {
            self.learned.insert(id, counts);
        }
        self.samples = samples;
        self.recent.retain(|old| old.expires > now);
        self.recent.push(event);
        Ok(())
    }
}

fn finite(value: f64) -> Result<f64, Denial> {
    value.is_finite().then_some(value).ok_or(Denial::NonFinite)
}

// Unicode format controls, default ignorables, line separators and braille blank.
// An unfolded header can still contain horizontal tabs.
fn invalid_header_char(c: char) -> bool {
    (c.is_control() && c != '\t')
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
            | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
            | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Feedback::{Ham, Spam};

    const POLICY: Policy = Policy {
        max_tokens: 3,
        max_token_bytes: 6,
        max_learned_tokens: 4,
        window_seconds: 10,
        max_per_tenant: 3,
        max_per_actor: 2,
    };

    const OWNER: Actor<'static> = Actor {
        tenant_id: 1,
        user_id: 7,
        generation: 2,
        active: true,
        guest: false,
        impersonated: false,
        agent: false,
        grant: Some(TrainingGrant::Owner),
    };

    fn mail(body: &str) -> Message<'_> {
        Message {
            tenant_id: 1,
            owner_id: 7,
            subject: "",
            body,
        }
    }

    fn admin() -> Actor<'static> {
        Actor {
            user_id: 9,
            grant: Some(TrainingGrant::Admin {
                actor_id: 9,
                generation: 2,
                tenant_id: 1,
                owner_id: 7,
                permission: "security.write",
                sod_enforced: true,
                active_class: Some("security"),
            }),
            ..OWNER
        }
    }

    #[test]
    fn rejects_invalid_bounds_instead_of_clamping() {
        for policy in [
            Policy {
                max_tokens: 0,
                ..POLICY
            },
            Policy {
                max_tokens: MAX_TOKENS + 1,
                ..POLICY
            },
            Policy {
                max_token_bytes: 0,
                ..POLICY
            },
            Policy {
                max_token_bytes: MAX_TOKEN_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_learned_tokens: 0,
                ..POLICY
            },
            Policy {
                max_learned_tokens: MAX_LEARNED_TOKENS + 1,
                ..POLICY
            },
            Policy {
                window_seconds: 0,
                ..POLICY
            },
            Policy {
                window_seconds: MAX_WINDOW_SECONDS + 1,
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
                max_per_actor: 0,
                ..POLICY
            },
            Policy {
                max_per_actor: POLICY.max_per_tenant + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(BayesGuard::new(1, policy), Err(InvalidPolicy)));
        }
        assert!(matches!(BayesGuard::new(0, POLICY), Err(Forbidden)));
    }

    #[test]
    fn count_before_dedup_and_learn_once_across_fields() {
        let mut guard = BayesGuard::new(1, POLICY).unwrap();
        let msg = Message {
            subject: "One\tONE",
            ..mail("one")
        };
        let extra = Message {
            body: "one\r\none",
            ..msg
        };
        assert_eq!(guard.train(OWNER, extra, Spam, 0), Err(TooManyTokens));
        assert_eq!(guard.score(extra, 0.0), Err(TooManyTokens));
        assert_eq!(guard.train(OWNER, msg, Spam, 0), Ok(()));
        assert_eq!(guard.learned.len(), 1);
        assert_eq!(guard.score(msg, 0.0), Ok((4.0_f64 / 3.0).ln()));
        assert_eq!(guard.score(mail("One!"), 0.0), guard.score(msg, 0.0));
        assert_eq!(guard.score(mail("new"), 0.25), Ok(0.25));
        assert_eq!(guard.train(OWNER, mail("one"), Ham, 0), Ok(()));
        assert_eq!(guard.score(msg, 0.0), Ok(0.0));
    }

    #[test]
    fn equal_word_frequencies_are_neutral_with_unequal_class_sizes() {
        let mut guard = BayesGuard::new(1, POLICY).unwrap();
        for (now, label) in [(0, Spam), (10, Spam), (20, Ham)] {
            guard.train(OWNER, mail("one"), label, now).unwrap();
            guard.train(OWNER, mail("two"), label, now).unwrap();
        }
        assert_eq!(guard.score(mail("one"), 0.25), Ok(0.25));
    }

    #[test]
    fn bounds_input_and_both_utf8_lengths_without_truncating() {
        let mut guard = BayesGuard::new(1, POLICY).unwrap();
        for body in ["abcdefg", "猫猫a", "İİİ", "ok abcdefg"] {
            assert_eq!(guard.train(OWNER, mail(body), Ham, 0), Err(TokenTooLong));
            assert_eq!(guard.score(mail(body), 0.0), Err(TokenTooLong));
        }
        assert_eq!(guard.train(OWNER, mail(" \r\n---"), Spam, 0), Err(NoTokens));
        let padding = " ".repeat(MAX_MESSAGE_BYTES);
        let large = Message {
            subject: "x",
            ..mail(&padding)
        };
        assert_eq!(guard.train(OWNER, large, Ham, 0), Err(MessageTooLarge));
        assert!(guard.recent.is_empty() && guard.learned.is_empty());
        assert_eq!(guard.train(OWNER, mail("猫猫 İİ abcdef"), Ham, 0), Ok(()));
        assert!(guard.score(mail("猫猫"), 0.0).unwrap() < 0.0);
    }

    #[test]
    fn rejects_unsafe_unfolded_subjects_and_omits_content_from_errors() {
        let guard = BayesGuard::new(1, POLICY).unwrap();
        for c in [
            '\r',
            '\n',
            '\0',
            '\u{7f}',
            '\u{85}',
            '\u{034f}',
            '\u{2028}',
            '\u{202e}',
            '\u{2067}',
            '\u{feff}',
            '\u{e0001}',
        ] {
            let subject = format!("hidden{c}");
            let err = guard.score(
                Message {
                    subject: &subject,
                    ..mail("private")
                },
                0.0,
            );
            assert_eq!(err, Err(InvalidSubject));
            assert_eq!(format!("{err:?}"), "Err(InvalidSubject)");
        }
        let subject = " ".repeat(MAX_SUBJECT_BYTES + 1);
        assert_eq!(
            guard.score(
                Message {
                    subject: &subject,
                    ..mail("ok")
                },
                0.0
            ),
            Err(InvalidSubject)
        );
        assert_eq!(
            format!("{:?}", guard.score(mail("private"), 0.0)),
            "Err(TokenTooLong)"
        );
    }

    #[test]
    fn same_owner_and_words_cannot_cross_tenants_or_share_quotas() {
        let mut first = BayesGuard::new(1, POLICY).unwrap();
        let mut second = BayesGuard::new(2, POLICY).unwrap();
        let a = mail("same");
        let b = Message { tenant_id: 2, ..a };
        let other = Actor {
            tenant_id: 2,
            ..OWNER
        };
        assert_eq!(first.train(OWNER, b, Spam, 0), Err(Forbidden));
        assert_eq!(first.train(other, b, Spam, 0), Err(Forbidden));
        assert_eq!(second.train(OWNER, b, Spam, 0), Err(Forbidden));
        assert_eq!(first.score(b, 0.0), Err(Forbidden));
        for _ in 0..POLICY.max_per_actor {
            first.train(OWNER, a, Spam, 0).unwrap();
        }
        assert_eq!(first.train(OWNER, a, Spam, 0), Err(RateLimited));
        assert_eq!(second.score(b, 0.0), Ok(0.0));
        second.train(other, b, Ham, 0).unwrap();
        assert!(second.score(b, 0.0).unwrap() < 0.0);
        assert!(first.score(a, 0.0).unwrap() > 0.0);
    }

    #[test]
    fn both_feedback_labels_require_a_direct_authorized_actor() {
        let mut guard = BayesGuard::new(1, POLICY).unwrap();
        for base in [OWNER, admin()] {
            for actor in [
                Actor {
                    active: false,
                    ..base
                },
                Actor {
                    guest: true,
                    ..base
                },
                Actor {
                    impersonated: true,
                    ..base
                },
                Actor {
                    agent: true,
                    ..base
                },
                Actor { user_id: 0, ..base },
                Actor {
                    generation: 0,
                    ..base
                },
                Actor {
                    grant: None,
                    ..base
                },
                Actor {
                    tenant_id: 2,
                    ..base
                },
            ] {
                for label in [Ham, Spam] {
                    assert_eq!(guard.train(actor, mail("ok"), label, -1), Err(Forbidden));
                }
            }
            for owner_id in [0, 8] {
                let msg = Message {
                    owner_id,
                    ..mail("ok")
                };
                assert_eq!(guard.train(base, msg, Spam, 0), Err(Forbidden));
            }
        }
        assert!(guard.learned.is_empty() && guard.recent.is_empty());
    }

    #[test]
    fn admin_proof_must_match_session_scope_permission_and_sod() {
        let mut guard = BayesGuard::new(1, POLICY).unwrap();
        let msg = mail("hello");
        for (actor_id, generation, tenant_id, permission, active_class) in [
            (8, 2, 1, "security.write", Some("security")),
            (9, 1, 1, "security.write", Some("security")),
            (9, 2, 2, "security.write", Some("security")),
            (9, 2, 1, "security.write.extra", Some("security")),
            (9, 2, 1, "mail.security", Some("security")),
            (9, 2, 1, "security.write", Some("audit")),
            (9, 2, 1, "security.write", None),
        ] {
            let actor = Actor {
                grant: Some(TrainingGrant::Admin {
                    actor_id,
                    generation,
                    tenant_id,
                    owner_id: 7,
                    permission,
                    sod_enforced: true,
                    active_class,
                }),
                ..admin()
            };
            assert_eq!(guard.train(actor, msg, Spam, 0), Err(Forbidden));
        }
        assert!(guard.learned.is_empty() && guard.recent.is_empty());
        assert_eq!(guard.train(admin(), msg, Spam, 0), Ok(()));
        assert_eq!(guard.train(admin(), msg, Ham, 1), Ok(()));
    }

    #[test]
    fn sliding_quota_spans_labels_and_sessions_with_exact_expiry() {
        let mut guard = BayesGuard::new(1, POLICY).unwrap();
        let msg = mail("word");
        guard.train(OWNER, msg, Spam, 0).unwrap();
        guard.train(OWNER, msg, Spam, 6).unwrap();
        let renewed = Actor {
            generation: 3,
            ..OWNER
        };
        assert_eq!(guard.train(renewed, msg, Ham, 7), Err(RateLimited));
        guard.train(admin(), msg, Ham, 8).unwrap();
        assert_eq!(guard.train(admin(), msg, Spam, 9), Err(RateLimited));
        assert_eq!(guard.train(renewed, msg, Ham, 10), Ok(()));
        assert_eq!(guard.score(msg, 0.0), Ok(0.0));
        assert_eq!(guard.train(admin(), msg, Spam, 15), Err(RateLimited));
        assert_eq!(guard.train(admin(), msg, Spam, 16), Ok(()));
        assert_eq!(guard.recent.len(), POLICY.max_per_tenant);
    }

    #[test]
    fn bad_clocks_and_nonfinite_priors_fail_before_processing_mail() {
        let mut guard = BayesGuard::new(1, POLICY).unwrap();
        let msg = mail("word");
        guard.train(OWNER, msg, Spam, 3).unwrap();
        for (now, reason) in [(-1, InvalidTime), (2, InvalidTime), (i64::MAX, Overflow)] {
            assert_eq!(guard.train(OWNER, mail(""), Ham, now), Err(reason));
        }
        for prior in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(guard.score(mail(""), prior), Err(NonFinite));
        }
        assert_eq!(guard.recent.len(), 1);
        assert_eq!(guard.score(msg, 0.0), Ok((4.0_f64 / 3.0).ln()));
        let last = i64::MAX - POLICY.window_seconds;
        assert_eq!(guard.train(OWNER, msg, Ham, last), Ok(()));
        assert_eq!(guard.train(OWNER, msg, Spam, last + 1), Err(Overflow));
        assert_eq!(guard.score(msg, 0.0), Ok(0.0));
    }

    #[test]
    fn table_capacity_and_counter_overflow_are_atomic() {
        let mut guard = BayesGuard::new(
            1,
            Policy {
                max_learned_tokens: 2,
                ..POLICY
            },
        )
        .unwrap();
        guard.train(OWNER, mail("a"), Ham, 0).unwrap();
        assert_eq!(guard.train(OWNER, mail("a b c"), Spam, 0), Err(TableFull));
        assert_eq!(guard.learned.len(), 1);
        assert_eq!(guard.score(mail("a"), 0.0), Ok(0.75_f64.ln()));
        let pair = mail("a b");
        guard.train(OWNER, pair, Spam, 0).unwrap();
        let ids = guard.tokenize(pair).unwrap();
        let last = ids.last().unwrap();
        guard.learned.get_mut(last).unwrap().spam = u32::MAX;
        let before = guard.score(pair, 0.0).unwrap();
        assert_eq!(guard.train(OWNER, pair, Spam, 10), Err(Overflow));
        assert_eq!(guard.score(pair, 0.0), Ok(before));
        assert_eq!(guard.recent.len(), 2);
        assert_eq!(guard.train(OWNER, pair, Ham, 10), Ok(()));
        assert_eq!(guard.recent.len(), 1);
    }
}
