//! In-memory outbound reservations for one tenant. Share the guard across
//! submission paths and delegates. Start only with known zero usage and
//! authoritative freeze state. A reducer must serialize durable freezes and
//! reservations with enqueue. Rebuilding this guard loses both.
#![forbid(unsafe_code)]

pub use crate::send_recipient_quota::Mailbox;
use std::collections::{HashMap, VecDeque};

const MINUTE: i64 = 60;
const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;

/// Hard evaluator ceilings, independent of the tenant's live policy.
pub const MAX_MAILBOXES_PER_TENANT: usize = 1_024;
pub const MAX_COUNTS: Counts = Counts {
    messages: 10_000,
    recipients: 100_000,
};

/// Trusted directory evidence for the authorized sending mailbox. A
/// compromise freeze takes precedence even if the mailbox is also inactive.
#[derive(Clone, Copy)]
pub struct MailboxStatus {
    pub mailbox: Mailbox,
    pub active: bool,
    pub frozen: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub messages: u64,
    pub recipients: u64,
}

/// Inclusive, positive caps. Each longer window must allow at least as
/// many messages and deliveries as the preceding window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub minute: Counts,
    pub hour: Counts,
    pub day: Counts,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Window {
    Minute,
    Hour,
    Day,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Inactive,
    Frozen,
    InvalidPolicy,
    InvalidCharge,
    InvalidTime,
    ClockRegression,
    MessageLimit(Window),
    RecipientLimit(Window),
    Capacity,
    Arithmetic,
}

impl Counts {
    fn valid_up_to(self, limit: Self) -> bool {
        (1..=limit.messages).contains(&self.messages)
            && (self.messages..=limit.recipients).contains(&self.recipients)
    }

    fn add(self, other: Self) -> Result<Self, Denial> {
        Ok(Self {
            messages: self
                .messages
                .checked_add(other.messages)
                .ok_or(Denial::Arithmetic)?,
            recipients: self
                .recipients
                .checked_add(other.recipients)
                .ok_or(Denial::Arithmetic)?,
        })
    }

    fn check_since(self, before: Self, limit: Self, window: Window) -> Result<(), Denial> {
        let messages = self
            .messages
            .checked_sub(before.messages)
            .ok_or(Denial::Arithmetic)?;
        let recipients = self
            .recipients
            .checked_sub(before.recipients)
            .ok_or(Denial::Arithmetic)?;
        if messages > limit.messages {
            return Err(Denial::MessageLimit(window));
        }
        if recipients > limit.recipients {
            return Err(Denial::RecipientLimit(window));
        }
        Ok(())
    }
}

struct Sample {
    at: i64,
    // Cumulative totals immediately before this batch. One binary search
    // per window finds its baseline without scanning the day on every denial.
    before: Counts,
}

#[derive(Default)]
struct Bucket {
    frozen: bool,
    total: Counts,
    history: VecDeque<Sample>,
}

pub struct SendLimitVelocityGuard {
    tenant_id: i64,
    buckets: HashMap<i64, Bucket>,
}

impl SendLimitVelocityGuard {
    /// Bind a fixed, trusted roster. Every mailbox has a slot for its freeze
    /// even under memory pressure. Sends cannot create or evict slots.
    pub fn new(tenant_id: i64, mailboxes: &[Mailbox]) -> Result<Self, Denial> {
        if tenant_id <= 0 || mailboxes.is_empty() {
            return Err(Denial::InvalidScope);
        }
        if mailboxes.len() > MAX_MAILBOXES_PER_TENANT {
            return Err(Denial::Capacity);
        }
        let mut buckets = HashMap::new();
        buckets
            .try_reserve(mailboxes.len())
            .map_err(|_| Denial::Capacity)?;
        for mailbox in mailboxes {
            if mailbox.tenant_id != tenant_id
                || mailbox.mailbox_id <= 0
                || buckets
                    .insert(mailbox.mailbox_id, Bucket::default())
                    .is_some()
            {
                return Err(Denial::InvalidScope);
            }
        }
        Ok(Self { tenant_id, buckets })
    }

    /// Apply trusted compromise evidence even without a pending send.
    /// Idempotent and terminal for the lifetime of this guard.
    pub fn freeze(&mut self, mailbox: Mailbox) -> Result<(), Denial> {
        if mailbox.tenant_id != self.tenant_id || mailbox.mailbox_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        self.buckets
            .get_mut(&mailbox.mailbox_id)
            .ok_or(Denial::InvalidScope)?
            .frozen = true;
        Ok(())
    }

    /// Match the authenticated sender to live evidence. Supply trusted Unix
    /// seconds and count all expanded envelope deliveries, including Bcc and
    /// repeats. Validate individual envelopes upstream. All six rolling caps
    /// cover (now - duration, now]. Only successful batches spend budget.
    pub fn charge(
        &mut self,
        sender: Mailbox,
        live: MailboxStatus,
        now: i64,
        policy: Policy,
        batch: Counts,
    ) -> Result<(), Denial> {
        if sender.tenant_id != self.tenant_id || sender.mailbox_id <= 0 || sender != live.mailbox {
            return Err(Denial::InvalidScope);
        }
        // Matching evidence is the sole write allowed on a denied request.
        if live.frozen {
            self.freeze(sender)?;
            return Err(Denial::Frozen);
        }
        if !live.active {
            return Err(Denial::Inactive);
        }
        if now < 0 || now.checked_add(DAY).is_none() {
            return Err(Denial::InvalidTime);
        }
        if !policy.minute.valid_up_to(policy.hour)
            || !policy.hour.valid_up_to(policy.day)
            || !policy.day.valid_up_to(MAX_COUNTS)
        {
            return Err(Denial::InvalidPolicy);
        }
        if !batch.valid_up_to(MAX_COUNTS) {
            return Err(Denial::InvalidCharge);
        }
        let bucket = self
            .buckets
            .get_mut(&sender.mailbox_id)
            .ok_or(Denial::InvalidScope)?;
        if bucket.frozen {
            return Err(Denial::Frozen);
        }
        bucket.reserve(now, policy, batch)
    }
}

impl Bucket {
    fn reserve(&mut self, now: i64, policy: Policy, batch: Counts) -> Result<(), Denial> {
        if self.history.back().is_some_and(|last| last.at > now) {
            return Err(Denial::ClockRegression);
        }
        let next = self.total.add(batch)?;
        let mut expired = 0;
        for (window, duration, limit) in [
            (Window::Minute, MINUTE, policy.minute),
            (Window::Hour, HOUR, policy.hour),
            (Window::Day, DAY, policy.day),
        ] {
            let cutoff = now.checked_sub(duration).ok_or(Denial::InvalidTime)?;
            let start = self.history.partition_point(|sample| sample.at <= cutoff);
            let before = self
                .history
                .get(start)
                .map_or(self.total, |sample| sample.before);
            next.check_since(before, limit, window)?;
            if window == Window::Day {
                expired = start;
            }
        }

        // A live sample costs at least one daily message. Reuse expired
        // slots only after every check passes, otherwise reserve fallibly.
        if expired == 0 {
            self.history.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        for _ in 0..expired {
            self.history.pop_front();
        }
        self.history.push_back(Sample {
            at: now,
            before: self.total,
        });
        self.total = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Mailbox = Mailbox {
        tenant_id: 1,
        mailbox_id: 7,
    };
    const B: Mailbox = Mailbox { mailbox_id: 8, ..A };
    const FOREIGN: Mailbox = Mailbox { tenant_id: 2, ..A };
    const ACTIVE: MailboxStatus = MailboxStatus {
        mailbox: A,
        active: true,
        frozen: false,
    };
    const ONE: Counts = counts(1, 1);
    const POLICY: Policy = Policy {
        minute: counts(2, 4),
        hour: counts(4, 8),
        day: counts(8, 16),
    };

    const fn counts(messages: u64, recipients: u64) -> Counts {
        Counts {
            messages,
            recipients,
        }
    }

    #[test]
    fn roster_is_bounded_and_tenant_local() -> Result<(), Denial> {
        for roster in [
            &[A, A][..],
            &[FOREIGN],
            &[Mailbox { mailbox_id: 0, ..A }],
            &[],
        ] {
            assert_eq!(
                SendLimitVelocityGuard::new(1, roster).err(),
                Some(Denial::InvalidScope)
            );
        }
        let full: Vec<_> = (1..=MAX_MAILBOXES_PER_TENANT)
            .map(|id| Mailbox {
                mailbox_id: id as i64,
                ..A
            })
            .collect();
        let mut first = SendLimitVelocityGuard::new(1, &full)?;
        assert_eq!(
            SendLimitVelocityGuard::new(1, &vec![A; MAX_MAILBOXES_PER_TENANT + 1]).err(),
            Some(Denial::Capacity)
        );
        first.freeze(A)?;
        let mut second = SendLimitVelocityGuard::new(2, &[FOREIGN])?;
        second.charge(
            FOREIGN,
            MailboxStatus {
                mailbox: FOREIGN,
                ..ACTIVE
            },
            0,
            POLICY,
            ONE,
        )
    }

    #[test]
    fn scope_and_eligibility_precede_budget_access() -> Result<(), Denial> {
        let mut guard = SendLimitVelocityGuard::new(1, &[A])?;
        for (sender, mailbox) in [(A, FOREIGN), (FOREIGN, FOREIGN), (A, B), (B, A), (B, B)] {
            let live = MailboxStatus {
                mailbox,
                frozen: true,
                ..ACTIVE
            };
            assert_eq!(
                guard.charge(sender, live, -1, POLICY, ONE),
                Err(Denial::InvalidScope)
            );
        }
        let inactive = MailboxStatus {
            active: false,
            ..ACTIVE
        };
        assert_eq!(
            guard.charge(A, inactive, -1, POLICY, ONE),
            Err(Denial::Inactive)
        );
        guard.charge(A, ACTIVE, 0, POLICY, POLICY.minute)
    }

    #[test]
    fn matching_freeze_is_terminal_even_on_an_invalid_send() -> Result<(), Denial> {
        for now in [-1, 0, i64::MAX] {
            let mut guard = SendLimitVelocityGuard::new(1, &[A, B])?;
            guard.charge(A, ACTIVE, 10, POLICY, POLICY.minute)?;
            let evidence = MailboxStatus {
                active: false,
                frozen: true,
                ..ACTIVE
            };
            let invalid = Policy {
                day: Counts::default(),
                ..POLICY
            };
            assert_eq!(
                guard.charge(A, evidence, now, invalid, Counts::default()),
                Err(Denial::Frozen)
            );
            assert_eq!(
                guard.charge(A, ACTIVE, DAY + 10, POLICY, ONE),
                Err(Denial::Frozen)
            );
            let other = MailboxStatus {
                mailbox: B,
                ..ACTIVE
            };
            guard.charge(B, other, 0, POLICY, ONE)?;
            guard.freeze(B)?;
            guard.freeze(B)?;
            assert_eq!(guard.charge(B, other, 0, POLICY, ONE), Err(Denial::Frozen));
        }
        Ok(())
    }

    #[test]
    fn rejects_bad_policy_and_charges_without_advancing_time() -> Result<(), Denial> {
        let mut guard = SendLimitVelocityGuard::new(1, &[A])?;
        for policy in [
            Policy {
                minute: counts(0, 1),
                ..POLICY
            },
            Policy {
                minute: counts(2, 1),
                ..POLICY
            },
            Policy {
                minute: counts(5, 5),
                ..POLICY
            },
            Policy {
                hour: counts(4, 17),
                ..POLICY
            },
            Policy {
                day: counts(MAX_COUNTS.messages + 1, MAX_COUNTS.recipients),
                ..POLICY
            },
            Policy {
                day: counts(8, MAX_COUNTS.recipients + 1),
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.charge(A, ACTIVE, DAY, policy, ONE),
                Err(Denial::InvalidPolicy)
            );
        }
        for batch in [
            counts(0, 1),
            counts(1, 0),
            counts(2, 1),
            counts(1, u64::MAX),
        ] {
            assert_eq!(
                guard.charge(A, ACTIVE, DAY, POLICY, batch),
                Err(Denial::InvalidCharge)
            );
        }
        let max = Policy {
            minute: MAX_COUNTS,
            hour: MAX_COUNTS,
            day: MAX_COUNTS,
        };
        guard.charge(A, ACTIVE, 0, max, MAX_COUNTS)
    }

    #[test]
    fn invalid_clock_cannot_probe_or_expire_history() -> Result<(), Denial> {
        let mut guard = SendLimitVelocityGuard::new(1, &[A])?;
        guard.charge(A, ACTIVE, 1, POLICY, POLICY.minute)?;
        for now in [-1, i64::MAX - DAY + 1, i64::MAX] {
            for mailbox in [A, B] {
                let live = MailboxStatus { mailbox, ..ACTIVE };
                assert_eq!(
                    guard.charge(mailbox, live, now, POLICY, ONE),
                    Err(Denial::InvalidTime)
                );
            }
        }
        assert_eq!(
            guard.charge(A, ACTIVE, 0, POLICY, ONE),
            Err(Denial::ClockRegression)
        );
        assert_eq!(
            guard.charge(A, ACTIVE, 1, POLICY, ONE),
            Err(Denial::MessageLimit(Window::Minute))
        );
        guard.charge(A, ACTIVE, i64::MAX - DAY, POLICY, ONE)
    }

    #[test]
    fn all_six_caps_roll_at_exact_age() -> Result<(), Denial> {
        let hour = Policy {
            hour: POLICY.minute,
            ..POLICY
        };
        let day = Policy {
            day: POLICY.minute,
            ..hour
        };
        for (window, duration, policy) in [
            (Window::Minute, MINUTE, POLICY),
            (Window::Hour, HOUR, hour),
            (Window::Day, DAY, day),
        ] {
            for (batch, reason) in [
                (counts(2, 2), Denial::MessageLimit(window)),
                (counts(1, 4), Denial::RecipientLimit(window)),
            ] {
                let mut guard = SendLimitVelocityGuard::new(1, &[A])?;
                guard.charge(A, ACTIVE, 59, policy, batch)?;
                assert_eq!(
                    guard.charge(A, ACTIVE, 58 + duration, policy, ONE),
                    Err(reason)
                );
                guard.charge(A, ACTIVE, 59 + duration, policy, batch)?;
            }
        }
        Ok(())
    }

    #[test]
    fn later_window_denial_is_atomic_and_expiry_preserves_live_suffix() -> Result<(), Denial> {
        let mut guard = SendLimitVelocityGuard::new(1, &[A])?;
        guard.charge(A, ACTIVE, 0, POLICY, counts(1, 4))?;
        guard.charge(A, ACTIVE, MINUTE, POLICY, counts(1, 3))?;
        assert_eq!(
            guard.charge(A, ACTIVE, 120, POLICY, counts(2, 2)),
            Err(Denial::RecipientLimit(Window::Hour))
        );
        guard.charge(A, ACTIVE, 120, POLICY, ONE)?;
        guard.charge(A, ACTIVE, HOUR, POLICY, POLICY.minute)?;
        assert_eq!(
            guard.charge(A, ACTIVE, HOUR + 1, POLICY, ONE),
            Err(Denial::MessageLimit(Window::Minute))
        );
        guard.charge(A, ACTIVE, HOUR + MINUTE, POLICY, ONE)?;
        assert_eq!(
            guard.charge(A, ACTIVE, DAY - 1, POLICY, POLICY.minute),
            Err(Denial::RecipientLimit(Window::Day))
        );
        guard.charge(A, ACTIVE, DAY, POLICY, POLICY.minute)?;
        assert_eq!(
            guard.charge(A, ACTIVE, DAY + MINUTE - 1, POLICY, ONE),
            Err(Denial::MessageLimit(Window::Minute))
        );
        guard.charge(A, ACTIVE, DAY + MINUTE, POLICY, ONE)
    }

    #[test]
    fn cumulative_overflow_cannot_consume_or_release_quota() -> Result<(), Denial> {
        let mut bucket = Bucket {
            total: counts(1, u64::MAX - 1),
            ..Bucket::default()
        };
        assert_eq!(
            bucket.reserve(0, POLICY, counts(1, 2)),
            Err(Denial::Arithmetic)
        );
        assert!(bucket.history.is_empty());
        bucket.reserve(0, POLICY, ONE)?;
        assert_eq!(bucket.reserve(DAY, POLICY, ONE), Err(Denial::Arithmetic));
        assert_eq!(bucket.history.len(), 1);
        Ok(())
    }
}
