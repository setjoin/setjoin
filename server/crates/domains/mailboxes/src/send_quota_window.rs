//! Mailbox storage admission, recipient tracking and outbound rate limits.
//! Share one [`SendQuotaWindow`] per tenant across all submission paths and
//! delegates, keyed by the authorized sending mailbox.
//! Only start empty for known zero usage. Restarting loses reservations.
//! Durable enforcement requires the reducer to serialize quota with enqueue.
#![forbid(unsafe_code)]

pub use crate::inbox_quota_warn_guard::Tier as QuotaTier;
pub use crate::send_recipient_quota::{Mailbox, WINDOW_SECONDS};
use setjoin_contracts::ids::MessageId;
use std::collections::{HashMap, VecDeque};

pub const MAX_MAILBOXES: usize = 65_536;
pub const MAX_CHARGES: usize = 1_048_576;

/// Primary mailbox limits in signed storage bytes, independent of rate limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MailboxQuota {
    issue_warning: i64,
    prohibit_send: i64,
    prohibit_send_receive: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MailboxOperation {
    UserSend,
    InboundDelivery,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MailboxQuotaError {
    NegativeSize,
    InvalidThresholdOrder,
    UsageOverflow,
    SendProhibited(QuotaTier),
    ReceiveProhibited,
}

impl MailboxQuota {
    pub fn new(
        issue_warning: i64,
        prohibit_send: i64,
        prohibit_send_receive: i64,
    ) -> Result<Self, MailboxQuotaError> {
        if issue_warning < 0 || prohibit_send < 0 || prohibit_send_receive < 0 {
            return Err(MailboxQuotaError::NegativeSize);
        }
        if issue_warning > prohibit_send || prohibit_send > prohibit_send_receive {
            return Err(MailboxQuotaError::InvalidThresholdOrder);
        }
        Ok(Self {
            issue_warning,
            prohibit_send,
            prohibit_send_receive,
        })
    }

    /// Check before charging a send. Added bytes count the stored sent copy
    /// (zero if omitted) or inbound delivery. The strictest inclusive limit wins.
    pub fn evaluate(
        self,
        operation: MailboxOperation,
        used_bytes: i64,
        added_bytes: i64,
    ) -> Result<QuotaTier, MailboxQuotaError> {
        if used_bytes < 0 || added_bytes < 0 {
            return Err(MailboxQuotaError::NegativeSize);
        }
        let projected = used_bytes
            .checked_add(added_bytes)
            .ok_or(MailboxQuotaError::UsageOverflow)?;
        let tier = if projected >= self.prohibit_send_receive {
            QuotaTier::ProhibitSendReceive
        } else if projected >= self.prohibit_send {
            QuotaTier::ProhibitSend
        } else if projected >= self.issue_warning {
            QuotaTier::IssueWarning
        } else {
            QuotaTier::Normal
        };
        match operation {
            MailboxOperation::UserSend if tier >= QuotaTier::ProhibitSend => {
                Err(MailboxQuotaError::SendProhibited(tier))
            }
            MailboxOperation::InboundDelivery if tier == QuotaTier::ProhibitSendReceive => {
                Err(MailboxQuotaError::ReceiveProhibited)
            }
            MailboxOperation::UserSend | MailboxOperation::InboundDelivery => Ok(tier),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrackingEvent {
    Submitted,
    Expanded,
    Delivered,
    Deferred,
    Failed,
    Journaled,
}

/// One delivery attempt per expanded recipient, keyed by internal message ID
/// and envelope ordinal. Never store addresses, headers or diagnostic text.
pub struct RecipientTracking {
    message_id: MessageId,
    recipient_index: u32,
    status: TrackingEvent,
}

impl RecipientTracking {
    pub fn submitted(message_id: MessageId, recipient_index: u32) -> Self {
        Self {
            message_id,
            recipient_index,
            status: TrackingEvent::Submitted,
        }
    }

    pub fn key(&self) -> (MessageId, u32) {
        (self.message_id, self.recipient_index)
    }

    pub fn status(&self) -> TrackingEvent {
        self.status
    }

    /// Reject skips and replays without changing the record. A retry after
    /// deferral starts a new attempt.
    #[must_use]
    pub fn advance(&mut self, next: TrackingEvent) -> bool {
        use TrackingEvent::{Deferred, Delivered, Expanded, Failed, Journaled, Submitted};
        match (self.status, next) {
            (Submitted, Expanded) | (Expanded, Delivered | Deferred | Failed | Journaled) => {
                self.status = next;
                true
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub messages: u32,
    pub total_recipients: u32,
}

/// Positive inclusive limits per mailbox, allowing at least one recipient
/// per message in each window. The burst must be shorter than
/// 24 hours and its limits cannot exceed the corresponding daily limits.
/// Storage limits apply tenant-wide with at least one record per mailbox
/// of configured capacity. Live records are never evicted to admit a send.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub daily: Counts,
    pub burst: Counts,
    pub burst_seconds: u64,
    pub max_mailboxes: usize,
    /// Each accepted batch occupies one record for 24 hours.
    pub max_charges: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    pub daily: Counts,
    pub burst: Counts,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Window {
    Daily,
    Burst,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidPolicy,
    InvalidCharge,
    ClockRegression,
    MessageLimit(Window),
    RecipientLimit(Window),
    MailboxCapacity,
    HistoryCapacity,
    AllocationFailed,
    InconsistentHistory,
}

impl Counts {
    fn project(self, charge: Self, limit: Self, window: Window) -> Result<Self, Error> {
        Ok(Self {
            messages: self
                .messages
                .checked_add(charge.messages)
                .filter(|&n| n <= limit.messages)
                .ok_or(Error::MessageLimit(window))?,
            total_recipients: self
                .total_recipients
                .checked_add(charge.total_recipients)
                .filter(|&n| n <= limit.total_recipients)
                .ok_or(Error::RecipientLimit(window))?,
        })
    }

    fn release(self, charge: Self) -> Result<Self, Error> {
        Ok(Self {
            messages: self
                .messages
                .checked_sub(charge.messages)
                .ok_or(Error::InconsistentHistory)?,
            total_recipients: self
                .total_recipients
                .checked_sub(charge.total_recipients)
                .ok_or(Error::InconsistentHistory)?,
        })
    }
}

#[derive(Clone, Copy)]
struct Charge {
    at: u64,
    mailbox_id: i64,
    counts: Counts,
}

pub struct SendQuotaWindow {
    tenant_id: i64,
    policy: Policy,
    last_observed: u64,
    usage: HashMap<i64, Usage>,
    // The burst window is a suffix of the daily queue. Each record crosses
    // each boundary once, even when the next send is for another mailbox.
    history: VecDeque<Charge>,
    burst_start: usize,
}

impl SendQuotaWindow {
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::InvalidScope);
        }
        if !(1..WINDOW_SECONDS).contains(&policy.burst_seconds)
            || !(1..=policy.daily.messages).contains(&policy.burst.messages)
            || policy.daily.total_recipients < policy.daily.messages
            || !(policy.burst.messages..=policy.daily.total_recipients)
                .contains(&policy.burst.total_recipients)
            || !(1..=MAX_MAILBOXES).contains(&policy.max_mailboxes)
            || !(policy.max_mailboxes..=MAX_CHARGES).contains(&policy.max_charges)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            policy,
            last_observed: 0,
            usage: HashMap::new(),
            history: VecDeque::new(),
            burst_start: 0,
        })
    }

    /// Reserve a complete batch or deny it without spending either budget.
    /// Count all expanded envelope deliveries, including Bcc and repeats.
    /// Each batch must contain at least one message and each message must
    /// have at least one recipient. Validate individual envelopes upstream.
    /// Use trusted Unix seconds. Both windows cover (now - duration, now].
    /// In-scope denials also advance the clock and expire old usage.
    pub fn charge(&mut self, sender: Mailbox, now: u64, counts: Counts) -> Result<Usage, Error> {
        if sender.tenant_id != self.tenant_id || sender.mailbox_id <= 0 {
            return Err(Error::InvalidScope);
        }
        self.advance(now)?;
        if counts.messages == 0 || counts.total_recipients < counts.messages {
            return Err(Error::InvalidCharge);
        }

        let mailbox_id = sender.mailbox_id;
        let prior = self.usage.get(&mailbox_id).copied();
        let used = prior.unwrap_or_default();
        let next = Usage {
            daily: used
                .daily
                .project(counts, self.policy.daily, Window::Daily)?,
            burst: used
                .burst
                .project(counts, self.policy.burst, Window::Burst)?,
        };
        if prior.is_none() && self.usage.len() >= self.policy.max_mailboxes {
            return Err(Error::MailboxCapacity);
        }
        if self.history.len() >= self.policy.max_charges {
            return Err(Error::HistoryCapacity);
        }

        // Complete both fallible reservations before publishing any debit.
        self.history
            .try_reserve(1)
            .map_err(|_| Error::AllocationFailed)?;
        if let Some(current) = self.usage.get_mut(&mailbox_id) {
            *current = next;
        } else {
            self.usage
                .try_reserve(1)
                .map_err(|_| Error::AllocationFailed)?;
            self.usage.insert(mailbox_id, next);
        }
        self.history.push_back(Charge {
            at: now,
            mailbox_id,
            counts,
        });
        Ok(next)
    }

    fn advance(&mut self, now: u64) -> Result<(), Error> {
        if now < self.last_observed {
            return Err(Error::ClockRegression);
        }
        self.last_observed = now;
        while let Some(event) = self.history.get(self.burst_start) {
            if now.checked_sub(event.at).ok_or(Error::ClockRegression)? < self.policy.burst_seconds
            {
                break;
            }
            let used = self
                .usage
                .get_mut(&event.mailbox_id)
                .ok_or(Error::InconsistentHistory)?;
            used.burst = used.burst.release(event.counts)?;
            self.burst_start = self
                .burst_start
                .checked_add(1)
                .ok_or(Error::InconsistentHistory)?;
        }
        while let Some(event) = self.history.front() {
            if now.checked_sub(event.at).ok_or(Error::ClockRegression)? < WINDOW_SECONDS {
                break;
            }
            let used = self
                .usage
                .get_mut(&event.mailbox_id)
                .ok_or(Error::InconsistentHistory)?;
            used.daily = used.daily.release(event.counts)?;
            if *used == Usage::default() {
                self.usage.remove(&event.mailbox_id);
            }
            self.burst_start = self
                .burst_start
                .checked_sub(1)
                .ok_or(Error::InconsistentHistory)?;
            self.history.pop_front();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::MailboxOperation::{InboundDelivery, UserSend};
    use super::MailboxQuotaError::{
        InvalidThresholdOrder, NegativeSize, ReceiveProhibited, SendProhibited, UsageOverflow,
    };
    use super::QuotaTier::{IssueWarning, Normal, ProhibitSend, ProhibitSendReceive};
    use super::TrackingEvent::{Deferred, Delivered, Expanded, Failed, Journaled, Submitted};
    use super::{
        Counts, Error, Mailbox, MailboxQuota, MailboxQuotaError, Policy, RecipientTracking,
        SendQuotaWindow, Usage, Window, MAX_CHARGES, MAX_MAILBOXES, WINDOW_SECONDS,
    };
    use setjoin_contracts::ids::{InvalidId, MessageId};

    const A: Mailbox = Mailbox {
        tenant_id: 1,
        mailbox_id: 7,
    };
    const B: Mailbox = Mailbox { mailbox_id: 8, ..A };
    const POLICY: Policy = Policy {
        daily: counts(5, 10),
        burst: counts(3, 6),
        burst_seconds: 10,
        max_mailboxes: 2,
        max_charges: 8,
    };

    const fn counts(messages: u32, total_recipients: u32) -> Counts {
        Counts {
            messages,
            total_recipients,
        }
    }

    #[test]
    fn storage_rejects_inverted_negative_and_overflowing_sizes() -> Result<(), MailboxQuotaError> {
        for quota in [MailboxQuota::new(2, 1, 3), MailboxQuota::new(1, 3, 2)] {
            assert_eq!(quota, Err(InvalidThresholdOrder));
        }
        for quota in [
            MailboxQuota::new(-1, 2, 3),
            MailboxQuota::new(1, -1, 3),
            MailboxQuota::new(1, 2, -1),
        ] {
            assert_eq!(quota, Err(NegativeSize));
        }
        let quota = MailboxQuota::new(1, 2, i64::MAX)?;
        for operation in [UserSend, InboundDelivery] {
            assert_eq!(quota.evaluate(operation, -1, 1), Err(NegativeSize));
            assert_eq!(quota.evaluate(operation, 1, -1), Err(NegativeSize));
            assert_eq!(quota.evaluate(operation, i64::MAX, 1), Err(UsageOverflow));
        }
        assert_eq!(
            quota.evaluate(InboundDelivery, i64::MAX - 1, 1),
            Err(ReceiveProhibited)
        );
        Ok(())
    }

    #[test]
    fn projected_storage_limits_are_inclusive_per_operation() -> Result<(), MailboxQuotaError> {
        let quota = MailboxQuota::new(10, 20, 30)?;
        let send_only = Err(SendProhibited(ProhibitSend));
        let both = Err(SendProhibited(ProhibitSendReceive));
        for (total, send, receive) in [
            (9, Ok(Normal), Ok(Normal)),
            (10, Ok(IssueWarning), Ok(IssueWarning)),
            (11, Ok(IssueWarning), Ok(IssueWarning)),
            (19, Ok(IssueWarning), Ok(IssueWarning)),
            (20, send_only, Ok(ProhibitSend)),
            (21, send_only, Ok(ProhibitSend)),
            (29, send_only, Ok(ProhibitSend)),
            (30, both, Err(ReceiveProhibited)),
            (31, both, Err(ReceiveProhibited)),
        ] {
            assert_eq!(quota.evaluate(UserSend, total, 0), send);
            assert_eq!(quota.evaluate(UserSend, total - 1, 1), send);
            assert_eq!(quota.evaluate(InboundDelivery, total - 1, 1), receive);
        }
        Ok(())
    }

    #[test]
    fn strictest_storage_threshold_wins_ties() -> Result<(), MailboxQuotaError> {
        let send = MailboxQuota::new(10, 10, 20)?;
        assert_eq!(
            send.evaluate(UserSend, 9, 1),
            Err(SendProhibited(ProhibitSend))
        );
        assert_eq!(send.evaluate(InboundDelivery, 9, 1), Ok(ProhibitSend));
        for (quota, used) in [
            (MailboxQuota::new(5, 10, 10)?, 10),
            (MailboxQuota::new(0, 0, 0)?, 0),
        ] {
            assert_eq!(
                quota.evaluate(UserSend, used, 0),
                Err(SendProhibited(ProhibitSendReceive))
            );
            assert_eq!(
                quota.evaluate(InboundDelivery, used, 0),
                Err(ReceiveProhibited)
            );
        }
        Ok(())
    }

    #[test]
    fn tracking_accepts_only_the_five_forward_edges() -> Result<(), InvalidId> {
        let id = MessageId::new(7)?;
        let events = [Submitted, Expanded, Delivered, Deferred, Failed, Journaled];
        let allowed = [
            (Submitted, Expanded),
            (Expanded, Delivered),
            (Expanded, Deferred),
            (Expanded, Failed),
            (Expanded, Journaled),
        ];
        for from in events {
            for next in events {
                let mut record = RecipientTracking::submitted(id, 0);
                if from != Submitted {
                    assert!(record.advance(Expanded));
                    if from != Expanded {
                        assert!(record.advance(from));
                    }
                }
                let valid = allowed.contains(&(from, next));
                assert_eq!(record.advance(next), valid, "{from:?} -> {next:?}");
                assert_eq!(record.status(), if valid { next } else { from });
                assert_eq!(record.key(), (id, 0));
            }
        }
        Ok(())
    }

    #[test]
    fn tracking_outcomes_are_independent_per_recipient() -> Result<(), InvalidId> {
        let id = MessageId::new(7)?;
        let mut first = RecipientTracking::submitted(id, 0);
        let mut second = RecipientTracking::submitted(id, 1);
        assert_ne!(first.key(), second.key());
        assert!(first.advance(Expanded));
        assert!(first.advance(Delivered));
        assert_eq!(second.status(), Submitted);
        assert!(second.advance(Expanded));
        assert!(second.advance(Deferred));
        assert_eq!(first.status(), Delivered);
        assert_eq!(second.status(), Deferred);
        Ok(())
    }

    #[test]
    fn rejects_invalid_or_unbounded_policy() {
        for policy in [
            Policy {
                daily: counts(0, 10),
                ..POLICY
            },
            Policy {
                daily: counts(5, 0),
                ..POLICY
            },
            Policy {
                burst: counts(0, 1),
                ..POLICY
            },
            Policy {
                burst: counts(1, 0),
                ..POLICY
            },
            Policy {
                daily: counts(7, 6),
                ..POLICY
            },
            Policy {
                burst: counts(3, 2),
                ..POLICY
            },
            Policy {
                burst: counts(6, 6),
                ..POLICY
            },
            Policy {
                burst: counts(1, 11),
                ..POLICY
            },
            Policy {
                burst_seconds: 0,
                ..POLICY
            },
            Policy {
                burst_seconds: WINDOW_SECONDS,
                ..POLICY
            },
            Policy {
                max_mailboxes: 0,
                ..POLICY
            },
            Policy {
                max_mailboxes: MAX_MAILBOXES + 1,
                max_charges: MAX_CHARGES,
                ..POLICY
            },
            Policy {
                max_charges: 1,
                ..POLICY
            },
            Policy {
                max_charges: MAX_CHARGES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                SendQuotaWindow::new(1, policy).err(),
                Some(Error::InvalidPolicy)
            );
        }
    }

    #[test]
    fn foreign_scope_cannot_spend_or_advance_time() -> Result<(), Error> {
        assert_eq!(
            SendQuotaWindow::new(0, POLICY).err(),
            Some(Error::InvalidScope)
        );
        let foreign = Mailbox { tenant_id: 2, ..A };
        let mut guard = SendQuotaWindow::new(1, POLICY)?;
        guard.charge(A, 10, POLICY.burst)?;
        for sender in [
            foreign,
            Mailbox { tenant_id: 0, ..A },
            Mailbox {
                mailbox_id: -1,
                ..A
            },
        ] {
            for charge in [counts(1, 1), counts(0, 0)] {
                assert_eq!(
                    guard.charge(sender, u64::MAX, charge),
                    Err(Error::InvalidScope)
                );
            }
        }
        assert_eq!(
            guard.charge(A, 10, counts(1, 1)),
            Err(Error::MessageLimit(Window::Burst))
        );
        guard.charge(B, 10, POLICY.burst)?;
        SendQuotaWindow::new(2, POLICY)?.charge(foreign, 0, POLICY.burst)?;
        Ok(())
    }

    #[test]
    fn malformed_batches_cannot_claim_slots() -> Result<(), Error> {
        let mut guard = SendQuotaWindow::new(1, POLICY)?;
        for charge in [counts(0, 0), counts(0, 1), counts(1, 0), counts(2, 1)] {
            assert_eq!(guard.charge(A, 0, charge), Err(Error::InvalidCharge));
        }
        assert!(guard.usage.is_empty());
        assert!(guard.history.is_empty());
        Ok(())
    }

    #[test]
    fn burst_denials_spend_nothing_and_expiry_rolls_per_batch() -> Result<(), Error> {
        let mut guard = SendQuotaWindow::new(1, POLICY)?;
        guard.charge(A, 7, counts(2, 3))?;
        assert_eq!(
            guard.charge(A, 8, counts(2, 2)),
            Err(Error::MessageLimit(Window::Burst))
        );
        assert_eq!(
            guard.charge(A, 8, counts(1, 4)),
            Err(Error::RecipientLimit(Window::Burst))
        );
        let full = guard.charge(A, 8, counts(1, 3))?;
        assert_eq!(
            full,
            Usage {
                daily: POLICY.burst,
                burst: POLICY.burst
            }
        );
        assert_eq!(
            guard.charge(A, 16, counts(1, 1)),
            Err(Error::MessageLimit(Window::Burst))
        );
        let next = guard.charge(A, 17, counts(1, 2))?;
        assert_eq!(next.burst, counts(2, 5));
        assert_eq!(next.daily, counts(4, 8));
        assert_eq!(guard.charge(A, 18, counts(1, 2))?.burst, counts(2, 4));
        Ok(())
    }

    #[test]
    fn daily_denials_spend_nothing_and_midnight_does_not_reset_usage() -> Result<(), Error> {
        let mut guard = SendQuotaWindow::new(1, POLICY)?;
        guard.charge(A, 5, counts(2, 4))?;
        guard.charge(A, 15, counts(2, 4))?;
        assert_eq!(
            guard.charge(A, 25, counts(2, 2)),
            Err(Error::MessageLimit(Window::Daily))
        );
        assert_eq!(
            guard.charge(A, 25, counts(1, 3)),
            Err(Error::RecipientLimit(Window::Daily))
        );
        let full = guard.charge(A, 25, counts(1, 2))?;
        assert_eq!(full.daily, POLICY.daily);
        assert_eq!(full.burst, counts(1, 2));
        assert_eq!(
            guard.charge(A, 86_404, counts(1, 1)),
            Err(Error::MessageLimit(Window::Daily))
        );
        let next = guard.charge(A, 86_405, counts(1, 1))?;
        assert_eq!(next.daily, counts(4, 7));
        assert_eq!(next.burst, counts(1, 1));
        Ok(())
    }

    #[test]
    fn simultaneous_expiries_preserve_the_live_burst_suffix() -> Result<(), Error> {
        let mut guard = SendQuotaWindow::new(1, POLICY)?;
        guard.charge(A, 0, counts(1, 2))?;
        guard.charge(B, 0, counts(1, 3))?;
        guard.charge(A, 0, counts(1, 1))?;
        guard.charge(B, WINDOW_SECONDS - 10, counts(1, 2))?;
        guard.charge(A, WINDOW_SECONDS - 1, counts(1, 3))?;
        let b = guard.charge(B, WINDOW_SECONDS, counts(1, 4))?;
        assert_eq!(b.daily, counts(2, 6));
        assert_eq!(b.burst, counts(1, 4));
        let a = guard.charge(A, WINDOW_SECONDS, counts(1, 2))?;
        assert_eq!(a.daily, counts(2, 5));
        assert_eq!(a.burst, counts(2, 5));
        assert_eq!(
            guard.charge(A, WINDOW_SECONDS + 9, counts(1, 4))?.burst,
            counts(2, 6)
        );
        Ok(())
    }

    #[test]
    fn clock_cannot_rewind_after_denial_or_expiry() -> Result<(), Error> {
        let mut guard = SendQuotaWindow::new(1, POLICY)?;
        guard.charge(A, 0, POLICY.burst)?;
        assert_eq!(
            guard.charge(A, 9, counts(1, 1)),
            Err(Error::MessageLimit(Window::Burst))
        );
        assert_eq!(
            guard.charge(B, 8, counts(1, 1)),
            Err(Error::ClockRegression)
        );
        assert_eq!(
            guard.charge(A, 8, counts(1, 1)),
            Err(Error::ClockRegression)
        );
        assert_eq!(guard.charge(B, u64::MAX, counts(1, 1))?.daily, counts(1, 1));
        assert_eq!(
            guard.charge(A, 0, counts(1, 1)),
            Err(Error::ClockRegression)
        );
        assert_eq!(guard.charge(B, u64::MAX, counts(1, 1))?.burst, counts(2, 2));
        Ok(())
    }

    #[test]
    fn full_table_keeps_exhausted_mailbox_until_its_last_charge_expires() -> Result<(), Error> {
        let mut guard = SendQuotaWindow::new(
            1,
            Policy {
                max_mailboxes: 1,
                ..POLICY
            },
        )?;
        guard.charge(A, 0, POLICY.burst)?;
        assert_eq!(
            guard.charge(B, 10, counts(1, 1)),
            Err(Error::MailboxCapacity)
        );
        assert_eq!(guard.charge(A, 10, counts(2, 4))?.daily, POLICY.daily);
        assert_eq!(
            guard.charge(B, 20, counts(1, 1)),
            Err(Error::MailboxCapacity)
        );
        assert_eq!(
            guard.charge(A, 20, counts(1, 1)),
            Err(Error::MessageLimit(Window::Daily))
        );
        assert_eq!(
            guard.charge(B, 86_409, counts(1, 1)),
            Err(Error::MailboxCapacity)
        );
        guard.charge(B, 86_410, POLICY.burst)?;
        assert_eq!(
            guard.charge(A, 86_409, counts(1, 1)),
            Err(Error::ClockRegression)
        );
        Ok(())
    }

    #[test]
    fn history_pressure_never_discards_live_debits() -> Result<(), Error> {
        let mut guard = SendQuotaWindow::new(
            1,
            Policy {
                max_charges: 2,
                ..POLICY
            },
        )?;
        guard.charge(A, 0, counts(1, 1))?;
        guard.charge(B, 1, counts(2, 3))?;
        assert_eq!(
            guard.charge(B, 10, counts(1, 1)),
            Err(Error::HistoryCapacity)
        );
        let next = guard.charge(B, WINDOW_SECONDS, counts(1, 2))?;
        assert_eq!(next.daily, counts(3, 5));
        assert_eq!(next.burst, counts(1, 2));
        assert_eq!(
            guard.charge(B, WINDOW_SECONDS + 1, counts(1, 1))?.daily,
            counts(2, 3)
        );
        Ok(())
    }

    #[test]
    fn arithmetic_overflow_cannot_reopen_either_budget() -> Result<(), Error> {
        let max = counts(u32::MAX, u32::MAX);
        let mut guard = SendQuotaWindow::new(
            1,
            Policy {
                daily: max,
                burst: max,
                ..POLICY
            },
        )?;
        guard.charge(A, 0, counts(1, u32::MAX - 1))?;
        assert_eq!(
            guard.charge(A, 0, counts(1, 2)),
            Err(Error::RecipientLimit(Window::Daily))
        );
        assert_eq!(guard.charge(A, 0, counts(1, 1))?.daily, counts(2, u32::MAX));
        guard.charge(B, 0, max)?;
        assert_eq!(
            guard.charge(B, 0, counts(1, 1)),
            Err(Error::MessageLimit(Window::Daily))
        );
        assert_eq!(guard.charge(B, WINDOW_SECONDS, max)?.daily, max);
        Ok(())
    }
}
