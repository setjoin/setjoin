//! In-memory admission for outbound DSNs and automatic bounces. Share one guard
//! across producers and charge once per report, after notification selection
//! and before generation. Suppress on any error. Send with a null reverse path.
//! The caller owns trusted envelope evidence, replay protection and coordination
//! across processes or restarts.
#![forbid(unsafe_code)]

use crate::dsn_delivery_status::Origin;
use crate::inbound::loop_breaker::LoopBreaker;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Hard ceiling across all tenants for each of the three expiry queues.
pub const MAX_EVENTS: usize = 16_384;

#[derive(Clone, Copy, Debug)]
pub struct Rate {
    pub reports: usize,
    pub window: Duration,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Case-folded original MAIL FROM within a tenant.
    pub per_sender: Rate,
    /// Exact DNS domain of that sender within the same tenant.
    pub per_domain: Rate,
    pub per_tenant: Rate,
    /// Live events per queue. A full queue suppresses new reports until expiry.
    pub capacity: usize,
}

/// Local evidence for the original recipients covered by this report.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub enum RecipientEvidence {
    #[default]
    Unverified,
    Forged,
    /// All reported recipients match accepted RCPTs in this tenant's trusted
    /// delivery record. Header fields and ORCPT cannot establish this.
    Verified,
}

#[derive(Clone, Copy)]
pub struct Attempt<'a> {
    /// Positive ID from the trusted delivery context.
    pub tenant_id: i64,
    /// Bare original MAIL FROM, with the same evidence used by DsnPlanner.
    pub original_sender: &'a str,
    pub origin: Origin,
    pub recipients: RecipientEvidence,
    /// Proposed sole destination of the generated report.
    pub rcpt_to: &'a str,
}

/// Safe to count or log without envelope data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidLimits,
    InvalidTenant,
    NullSender,
    UnverifiedSender,
    UnverifiedRecipients,
    ForgedRecipient,
    InvalidMailbox,
    ClockRegression,
    SenderLimit,
    DomainLimit,
    TenantLimit,
    Capacity,
}

impl Attempt<'_> {
    fn verified_domain(&self) -> Result<&str, Rejection> {
        let sender = self.original_sender;
        if matches!(sender, "" | "<>") {
            return Err(Rejection::NullSender);
        }
        if self.tenant_id <= 0 {
            return Err(Rejection::InvalidTenant);
        }
        if self.origin != Origin::AcceptedVerifiedSender {
            return Err(Rejection::UnverifiedSender);
        }
        match self.recipients {
            RecipientEvidence::Unverified => return Err(Rejection::UnverifiedRecipients),
            RecipientEvidence::Forged => return Err(Rejection::ForgedRecipient),
            RecipientEvidence::Verified => {}
        }

        // Match the planner's bare ASCII mailbox profile. LoopBreaker also
        // accepts wrapped header addresses, which are invalid envelope inputs.
        if sender.len() > 254
            || self.rcpt_to.len() > 254
            || sender.starts_with('<')
            || sender.trim_ascii() != sender
            || LoopBreaker::default().check(&[], sender).is_err()
        {
            return Err(Rejection::InvalidMailbox);
        }
        let (local, domain) = sender.split_once('@').ok_or(Rejection::InvalidMailbox)?;
        // Preserve local-part case for authorization, even though case variants
        // share a quota. A domain-level match cannot authorize a redirect.
        if !self
            .rcpt_to
            .split_once('@')
            .is_some_and(|(user, host)| user == local && host.eq_ignore_ascii_case(domain))
        {
            return Err(Rejection::ForgedRecipient);
        }
        Ok(domain)
    }
}

// Each live count has at least one event in the FIFO. Expiration removes the
// last reference to idle keys, including keys never seen again after a burst.
struct Window<K> {
    rate: Rate,
    events: VecDeque<(Instant, K)>,
    counts: HashMap<K, usize>,
}

impl<K: Clone + Eq + Hash> Window<K> {
    fn new(rate: Rate) -> Self {
        Self {
            rate,
            events: VecDeque::new(),
            counts: HashMap::new(),
        }
    }

    fn expire(&mut self, now: Instant) -> Result<(), Rejection> {
        while let Some((at, key)) = self.events.front() {
            let age = now
                .checked_duration_since(*at)
                .ok_or(Rejection::ClockRegression)?;
            if age < self.rate.window {
                break;
            }
            let count = self.counts.get_mut(key).ok_or(Rejection::Capacity)?;
            *count = count.checked_sub(1).ok_or(Rejection::Capacity)?;
            if *count == 0 {
                self.counts.remove(key);
            }
            self.events.pop_front();
        }
        Ok(())
    }

    fn prepare(&mut self, key: &K, limit: Rejection, capacity: usize) -> Result<usize, Rejection> {
        let current = self.counts.get(key).copied().unwrap_or(0);
        if current >= self.rate.reports {
            return Err(limit);
        }
        if self.events.len() >= capacity {
            return Err(Rejection::Capacity);
        }
        self.events
            .try_reserve(1)
            .map_err(|_| Rejection::Capacity)?;
        if current == 0 {
            self.counts
                .try_reserve(1)
                .map_err(|_| Rejection::Capacity)?;
        }
        current.checked_add(1).ok_or(Rejection::Capacity)
    }

    fn record(&mut self, now: Instant, key: K, count: usize) {
        self.counts.insert(key.clone(), count);
        self.events.push_back((now, key));
    }
}

type TenantKey = (i64, Arc<str>);

pub struct DsnRateGuard {
    senders: Window<TenantKey>,
    domains: Window<TenantKey>,
    tenants: Window<i64>,
    capacity: usize,
    last_seen: Option<Instant>,
}

impl DsnRateGuard {
    /// All rates must be positive and fit the shared storage bound.
    pub fn new(limits: Limits) -> Result<Self, Rejection> {
        if !(1..=MAX_EVENTS).contains(&limits.capacity)
            || [limits.per_sender, limits.per_domain, limits.per_tenant]
                .iter()
                .any(|rate| rate.window.is_zero() || !(1..=limits.capacity).contains(&rate.reports))
        {
            return Err(Rejection::InvalidLimits);
        }
        Ok(Self {
            senders: Window::new(limits.per_sender),
            domains: Window::new(limits.per_domain),
            tenants: Window::new(limits.per_tenant),
            capacity: limits.capacity,
            last_seen: None,
        })
    }

    /// Charge all three sliding windows (now - window, now] or none. Sample
    /// the local monotonic clock under the same lock as this call. Regressions
    /// suppress reports until the clock catches up, even after a refusal.
    pub fn try_acquire(&mut self, attempt: Attempt<'_>, now: Instant) -> Result<(), Rejection> {
        if self.last_seen.is_some_and(|last| now < last) {
            return Err(Rejection::ClockRegression);
        }
        self.last_seen = Some(now);
        let domain = attempt.verified_domain()?;
        let tenant = attempt.tenant_id;
        let sender = (
            tenant,
            Arc::from(attempt.original_sender.to_ascii_lowercase()),
        );
        let domain = (tenant, Arc::from(domain.to_ascii_lowercase()));

        self.senders.expire(now)?;
        self.domains.expire(now)?;
        self.tenants.expire(now)?;

        let sender_count = self
            .senders
            .prepare(&sender, Rejection::SenderLimit, self.capacity)?;
        let domain_count = self
            .domains
            .prepare(&domain, Rejection::DomainLimit, self.capacity)?;
        let tenant_count = self
            .tenants
            .prepare(&tenant, Rejection::TenantLimit, self.capacity)?;

        self.senders.record(now, sender, sender_count);
        self.domains.record(now, domain, domain_count);
        self.tenants.record(now, tenant, tenant_count);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Rejection::*;

    const SENDER: &str = "User+tag@example.test";

    fn attempt(tenant_id: i64, mailbox: &str) -> Attempt<'_> {
        Attempt {
            tenant_id,
            original_sender: mailbox,
            origin: Origin::AcceptedVerifiedSender,
            recipients: RecipientEvidence::Verified,
            rcpt_to: mailbox,
        }
    }

    fn rate(reports: usize, seconds: u64) -> Rate {
        Rate {
            reports,
            window: Duration::from_secs(seconds),
        }
    }

    fn limits() -> Limits {
        Limits {
            per_sender: rate(2, 10),
            per_domain: rate(3, 20),
            per_tenant: rate(4, 30),
            capacity: 8,
        }
    }

    #[test]
    fn invalid_limits_never_disable_enforcement() {
        for capacity in [0, 3, MAX_EVENTS + 1, usize::MAX] {
            assert!(matches!(
                DsnRateGuard::new(Limits {
                    capacity,
                    ..limits()
                }),
                Err(InvalidLimits)
            ));
        }
        for invalid in [rate(0, 10), rate(1, 0), rate(usize::MAX, 1)] {
            for config in [
                Limits {
                    per_sender: invalid,
                    ..limits()
                },
                Limits {
                    per_domain: invalid,
                    ..limits()
                },
                Limits {
                    per_tenant: invalid,
                    ..limits()
                },
            ] {
                assert!(matches!(DsnRateGuard::new(config), Err(InvalidLimits)));
            }
        }
    }

    #[test]
    fn suppresses_null_paths_untrusted_envelopes_and_redirects_without_charging() {
        let now = Instant::now();
        let mut guard = DsnRateGuard::new(limits()).unwrap();
        let good = attempt(1, SENDER);
        for original_sender in ["", "<>"] {
            assert_eq!(
                guard.try_acquire(
                    Attempt {
                        original_sender,
                        ..good
                    },
                    now
                ),
                Err(NullSender)
            );
        }
        for tenant in [0, -1] {
            assert_eq!(
                guard.try_acquire(attempt(tenant, SENDER), now),
                Err(InvalidTenant)
            );
        }
        for origin in [Origin::Unverified, Origin::Rejected] {
            assert_eq!(
                guard.try_acquire(Attempt { origin, ..good }, now),
                Err(UnverifiedSender)
            );
        }
        for (recipients, reason) in [
            (RecipientEvidence::default(), UnverifiedRecipients),
            (RecipientEvidence::Forged, ForgedRecipient),
        ] {
            assert_eq!(
                guard.try_acquire(Attempt { recipients, ..good }, now),
                Err(reason)
            );
        }
        for rcpt_to in [
            "user+tag@example.test",
            "User@example.test",
            "User+tag@elsewhere.test",
            "User+tag@example.test\r\n",
            "<>",
        ] {
            assert_eq!(
                guard.try_acquire(Attempt { rcpt_to, ..good }, now),
                Err(ForgedRecipient)
            );
        }
        assert!(guard.senders.events.is_empty());
        assert!(guard.domains.events.is_empty());
        assert!(guard.tenants.events.is_empty());
        assert_eq!(
            guard.try_acquire(
                Attempt {
                    rcpt_to: "User+tag@EXAMPLE.TEST",
                    ..good
                },
                now
            ),
            Ok(())
        );
    }

    #[test]
    fn only_bounded_bare_mailboxes_are_eligible() {
        let now = Instant::now();
        let mut guard = DsnRateGuard::new(limits()).unwrap();
        let longest = format!(
            "{}@{}.{}.{}",
            "a".repeat(64),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(longest.len(), 254);
        for bad in [
            " user@example.test",
            "<user@example.test>",
            "a..b@example.test",
            "a@@example.test",
            "a@-example.test",
            "a@b.test.",
            "a@b.test\0",
            "a\r\nBcc:x@b.test",
            "é@example.test",
            &format!("{}@a.test", "a".repeat(65)),
            &format!("a@{}.test", "a".repeat(64)),
            &format!("{longest}e"),
        ] {
            assert_eq!(guard.try_acquire(attempt(1, bad), now), Err(InvalidMailbox));
        }
        let huge = "x".repeat(65_536);
        assert_eq!(
            guard.try_acquire(
                Attempt {
                    rcpt_to: &huge,
                    ..attempt(1, SENDER)
                },
                now
            ),
            Err(InvalidMailbox)
        );
        assert_eq!(guard.try_acquire(attempt(1, &longest), now), Ok(()));
    }

    #[test]
    fn sender_window_slides_per_event_and_cannot_be_reset_by_case_changes() {
        let start = Instant::now();
        let mut guard = DsnRateGuard::new(Limits {
            per_domain: rate(5, 10),
            per_tenant: rate(5, 10),
            ..limits()
        })
        .unwrap();
        let mut submit =
            |t, mailbox| guard.try_acquire(attempt(1, mailbox), start + Duration::from_secs(t));
        assert_eq!(submit(0, SENDER), Ok(()));
        assert_eq!(submit(8, SENDER), Ok(()));
        assert_eq!(submit(9, "user+TAG@EXAMPLE.TEST"), Err(SenderLimit));
        assert_eq!(submit(10, SENDER), Ok(()));
        assert_eq!(submit(10, SENDER), Err(SenderLimit));
        assert_eq!(submit(17, SENDER), Err(SenderLimit));
        assert_eq!(submit(18, SENDER), Ok(()));
    }

    #[test]
    fn domain_and_tenant_windows_are_independent_and_refusals_are_atomic() {
        let start = Instant::now();
        let mut guard = DsnRateGuard::new(limits()).unwrap();
        let mut submit = |t, tenant, mailbox| {
            guard.try_acquire(attempt(tenant, mailbox), start + Duration::from_secs(t))
        };
        assert_eq!(submit(0, 1, SENDER), Ok(()));
        assert_eq!(submit(0, 1, SENDER), Ok(()));
        assert_eq!(submit(0, 1, SENDER), Err(SenderLimit));
        assert_eq!(submit(1, 1, "b@example.test"), Ok(()));
        assert_eq!(submit(2, 1, "c@EXAMPLE.test"), Err(DomainLimit));
        assert_eq!(submit(2, 1, "d@other.test"), Ok(()));
        assert_eq!(submit(3, 1, "e@other.test"), Err(TenantLimit));
        assert_eq!(submit(3, 2, SENDER), Ok(()));
        assert_eq!(submit(19, 1, SENDER), Err(DomainLimit));
        assert_eq!(submit(20, 1, SENDER), Err(TenantLimit));
        assert_eq!(submit(29, 1, SENDER), Err(TenantLimit));
        assert!(guard.senders.counts.is_empty());
        assert!(guard.domains.counts.is_empty());
        assert_eq!(guard.tenants.counts.get(&1), Some(&4));
        assert_eq!(
            guard.try_acquire(attempt(1, SENDER), start + Duration::from_secs(30)),
            Ok(())
        );
    }

    #[test]
    fn capacity_never_evicts_live_events_and_idle_keys_are_reclaimed() {
        let start = Instant::now();
        let mut guard = DsnRateGuard::new(Limits {
            capacity: 4,
            ..limits()
        })
        .unwrap();
        for tenant in 1..=4 {
            assert_eq!(guard.try_acquire(attempt(tenant, SENDER), start), Ok(()));
        }
        for tenant in 5..=1000 {
            assert_eq!(
                guard.try_acquire(attempt(tenant, SENDER), start),
                Err(Capacity)
            );
        }
        assert_eq!(guard.senders.counts.len(), 4);
        assert_eq!(guard.domains.counts.len(), 4);
        assert_eq!(guard.tenants.counts.len(), 4);
        let later = start + Duration::from_secs(20);
        assert_eq!(guard.try_acquire(attempt(5, SENDER), later), Err(Capacity));
        assert!(guard.senders.events.is_empty());
        assert!(guard.domains.events.is_empty());
        assert_eq!(guard.tenants.events.len(), 4);
        assert_eq!(
            guard.try_acquire(attempt(5, SENDER), start + Duration::from_secs(30)),
            Ok(())
        );
        assert_eq!(guard.senders.counts.len(), 1);
        assert_eq!(guard.domains.counts.len(), 1);
        assert_eq!(guard.tenants.counts.len(), 1);
        assert_eq!(guard.tenants.counts.get(&5), Some(&1));
    }

    #[test]
    fn mixed_bursts_match_a_full_history_of_accepted_reports() {
        // Keep expired entries in the reference model. Each query recomputes
        // counts from scratch, including the shared capacity of each queue.
        let mut history: Vec<(u64, i64, &str, &str)> = Vec::new();
        let mut guard = DsnRateGuard::new(Limits {
            per_sender: rate(2, 17),
            per_domain: rate(3, 13),
            per_tenant: rate(4, 11),
            capacity: 10,
        })
        .unwrap();
        let start = Instant::now();
        for t in 0..120 {
            for (tenant, sender, domain) in [
                (1, SENDER, "example.test"),
                (2, SENDER, "example.test"),
                (1, "b@example.test", "example.test"),
                (3, "b@example.test", "example.test"),
                (1, "c@other.test", "other.test"),
                (2, "c@other.test", "other.test"),
                (1, "d@other.test", "other.test"),
            ] {
                let live = |span| history.iter().filter(move |(at, ..)| t - at < span);
                let expected = live(17).count() < 10
                    && live(17)
                        .filter(|(_, id, s, _)| *id == tenant && *s == sender)
                        .count()
                        < 2
                    && live(13)
                        .filter(|(_, id, _, d)| *id == tenant && *d == domain)
                        .count()
                        < 3
                    && live(11).filter(|(_, id, ..)| *id == tenant).count() < 4;
                let now = start + Duration::from_secs(t);
                let actual = guard.try_acquire(attempt(tenant, sender), now);
                assert_eq!(actual.is_ok(), expected, "tick {t}, result {actual:?}");
                if expected {
                    history.push((t, tenant, sender, domain));
                }
            }
        }
    }

    #[test]
    fn clock_regression_cannot_reopen_a_window_or_move_the_watermark() {
        let start = Instant::now();
        let mut guard = DsnRateGuard::new(limits()).unwrap();
        let mut submit =
            |t, tenant| guard.try_acquire(attempt(tenant, SENDER), start + Duration::from_secs(t));
        assert_eq!(submit(0, 1), Ok(()));
        assert_eq!(submit(0, 1), Ok(()));
        assert_eq!(submit(9, 1), Err(SenderLimit));
        assert_eq!(submit(1, 2), Err(ClockRegression));
        assert_eq!(submit(8, 2), Err(ClockRegression));
        assert_eq!(submit(9, 1), Err(SenderLimit));
        assert_eq!(submit(9, 2), Ok(()));
        assert_eq!(submit(10, 1), Ok(()));
    }
}
