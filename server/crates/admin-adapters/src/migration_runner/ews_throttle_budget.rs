//! Share one budget across all EWS jobs for a source tenant. The caller owns
//! the work queues, decodes SOAP faults and supplies milliseconds from one clock.
//! Reserve before sending and finish every slot, including cancelled requests.
//!
//! Busy replies halve the affected concurrency limit, down to one. Without a
//! hint, waits start at the minimum and double up to the maximum. Each success
//! admitted after cooldown resets the delay and restores one slot up to policy.
#![forbid(unsafe_code)]

use std::collections::{btree_map::Entry, BTreeMap};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub per_mailbox: usize,
    pub per_tenant: usize,
    pub min_backoff_ms: u64,
    pub max_backoff_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidPolicy;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    Mailbox,
    Tenant,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Success,
    /// Includes cancellation. Release capacity without signalling recovery.
    Failed,
    /// EWS ErrorServerBusy / ServerBusyException. Use mailbox scope unless
    /// the provider indicates tenant-wide pressure. Omit an unusable hint.
    ServerBusy {
        scope: Scope,
        /// Decoded BackOffMilliseconds.
        back_off_milliseconds: Option<u64>,
    },
}

/// A single reservation. Only the issuing budget can consume it.
#[must_use = "return the slot to ThrottleBudget::finish"]
pub struct Slot {
    mailbox: Arc<str>,
    admitted_ms: u64,
}

impl Slot {
    pub fn mailbox(&self) -> &str {
        &self.mailbox
    }
}

struct Window {
    limit: usize,
    in_flight: usize,
    busy_ms: Option<u64>,
    delay_ms: u64,
}

impl Window {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            in_flight: 0,
            busy_ms: None,
            delay_ms: 0,
        }
    }

    fn remaining_ms(&self, now_ms: u64) -> u64 {
        // Never form a deadline that could overflow. A clock rollback earns
        // no elapsed time, even at the boundary of the timestamp range.
        let elapsed = self.busy_ms.and_then(|start| now_ms.checked_sub(start));
        self.delay_ms.saturating_sub(elapsed.unwrap_or_default())
    }

    fn available(&self, now_ms: u64) -> bool {
        self.in_flight < self.limit && self.remaining_ms(now_ms) == 0
    }

    fn busy(&mut self, now_ms: u64, hint: Option<u64>, policy: Policy) {
        let delay = hint
            .unwrap_or_else(|| self.delay_ms.saturating_mul(2))
            .max(policy.min_backoff_ms)
            .min(policy.max_backoff_ms);
        // Concurrent busy replies may extend an active wait, never shorten it.
        self.delay_ms = delay.max(self.remaining_ms(now_ms));
        self.busy_ms = Some(now_ms);
        self.limit = (self.limit / 2).max(1);
    }

    fn success(&mut self, admitted_ms: u64, ceiling: usize) {
        // A request already in flight when the fault arrived proves nothing
        // about recovery, even if its reply arrived after the cooldown.
        if self.busy_ms.is_none_or(|busy| admitted_ms > busy) {
            self.delay_ms = 0;
            self.limit = self.limit.saturating_add(1).min(ceiling);
        }
    }
}

pub struct ThrottleBudget {
    policy: Policy,
    tenant: Window,
    mailboxes: BTreeMap<Arc<str>, Window>,
    last_served: Option<Arc<str>>,
    clock_ms: u64,
}

impl ThrottleBudget {
    pub fn new(policy: Policy) -> Result<Self, InvalidPolicy> {
        if policy.per_mailbox == 0
            || policy.per_tenant == 0
            || policy.min_backoff_ms == 0
            || policy.min_backoff_ms > policy.max_backoff_ms
        {
            return Err(InvalidPolicy);
        }
        Ok(Self {
            policy,
            tenant: Window::new(policy.per_tenant),
            mailboxes: BTreeMap::new(),
            last_served: None,
            clock_ms: 0,
        })
    }

    /// Time until both cooldowns expire. In-flight limits apply separately.
    pub fn remaining_ms(&self, mailbox: &str, now_ms: u64) -> u64 {
        let now = now_ms.max(self.clock_ms);
        let local = self
            .mailboxes
            .get(mailbox)
            .map_or(0, |w| w.remaining_ms(now));
        local.max(self.tenant.remaining_ms(now))
    }

    /// Pass all pending source mailbox identities on each call. Visit eligible
    /// IDs in lexical round-robin order, independent of input order or duplicates.
    /// A blocked poll leaves the cursor in place.
    pub fn try_acquire(&mut self, pending: &[&str], now_ms: u64) -> Option<Slot> {
        self.clock_ms = self.clock_ms.max(now_ms);
        if !self.tenant.available(self.clock_ms) {
            return None;
        }
        let last = self.last_served.as_deref();
        let id = pending
            .iter()
            .copied()
            .filter(|&id| {
                self.mailboxes
                    .get(id)
                    .is_none_or(|window| window.available(self.clock_ms))
            })
            .min_by_key(|&id| (last.is_some_and(|cursor| id <= cursor), id))?;

        let mailbox = self
            .mailboxes
            .get_key_value(id)
            .map_or_else(|| Arc::<str>::from(id), |(key, _)| Arc::clone(key));
        let local = self
            .mailboxes
            .entry(Arc::clone(&mailbox))
            .or_insert_with(|| Window::new(self.policy.per_mailbox));
        let tenant_count = self.tenant.in_flight.checked_add(1)?;
        local.in_flight = local.in_flight.checked_add(1)?;
        self.tenant.in_flight = tenant_count;
        self.last_served = Some(Arc::clone(&mailbox));
        Some(Slot {
            mailbox,
            admitted_ms: self.clock_ms,
        })
    }

    /// Release both reservations. A foreign slot is returned intact, even
    /// when both tenants have a mailbox with the same ID.
    pub fn finish(&mut self, slot: Slot, outcome: Outcome, now_ms: u64) -> Result<(), Slot> {
        let Entry::Occupied(mut entry) = self.mailboxes.entry(Arc::clone(&slot.mailbox)) else {
            return Err(slot);
        };
        if !Arc::ptr_eq(entry.key(), &slot.mailbox) {
            return Err(slot);
        }
        let local = entry.get_mut();
        let (Some(tenant_count), Some(local_count)) = (
            self.tenant.in_flight.checked_sub(1),
            local.in_flight.checked_sub(1),
        ) else {
            return Err(slot);
        };
        self.tenant.in_flight = tenant_count;
        local.in_flight = local_count;
        self.clock_ms = self.clock_ms.max(now_ms);
        match outcome {
            Outcome::Success => {
                local.success(slot.admitted_ms, self.policy.per_mailbox);
                self.tenant
                    .success(slot.admitted_ms, self.policy.per_tenant);
            }
            Outcome::Failed => {}
            Outcome::ServerBusy {
                scope,
                back_off_milliseconds,
            } => {
                let window = match scope {
                    Scope::Mailbox => &mut *local,
                    Scope::Tenant => &mut self.tenant,
                };
                window.busy(self.clock_ms, back_off_milliseconds, self.policy);
            }
        }
        if local_count == 0 && local.delay_ms == 0 && local.limit == self.policy.per_mailbox {
            entry.remove();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        per_mailbox: 2,
        per_tenant: 3,
        min_backoff_ms: 10,
        max_backoff_ms: 50,
    };

    fn busy(hint: Option<u64>) -> Outcome {
        Outcome::ServerBusy {
            scope: Scope::Mailbox,
            back_off_milliseconds: hint,
        }
    }

    fn take(budget: &mut ThrottleBudget, id: &str, now: u64) -> Slot {
        budget
            .try_acquire(&[id], now)
            .expect("expected a free slot")
    }

    #[test]
    fn rejects_invalid_limits() {
        for policy in [
            Policy {
                per_mailbox: 0,
                ..POLICY
            },
            Policy {
                per_tenant: 0,
                ..POLICY
            },
            Policy {
                min_backoff_ms: 0,
                ..POLICY
            },
            Policy {
                max_backoff_ms: 9,
                ..POLICY
            },
        ] {
            assert_eq!(ThrottleBudget::new(policy).err(), Some(InvalidPolicy));
        }
    }

    #[test]
    fn reserves_both_caps_and_releases_on_failure() -> Result<(), InvalidPolicy> {
        let mut budget = ThrottleBudget::new(POLICY)?;
        assert!(budget.try_acquire(&[], 0).is_none());
        let a = take(&mut budget, "a", 0);
        let b = take(&mut budget, "a", 0);
        assert!(budget.try_acquire(&["a"], 0).is_none());
        let c = budget.try_acquire(&["a", "b"], 0).expect("b eligible");
        assert_eq!(c.mailbox(), "b");
        assert!(budget.try_acquire(&["c"], 0).is_none());
        assert!(budget.finish(a, Outcome::Failed, 1).is_ok());
        let d = take(&mut budget, "a", 1);
        for slot in [b, c, d] {
            assert!(budget.finish(slot, Outcome::Success, 1).is_ok());
        }
        assert!(budget.mailboxes.is_empty());
        assert_eq!(budget.tenant.in_flight, 0);
        Ok(())
    }

    #[test]
    fn duplicates_reordering_and_blocked_polls_do_not_change_turns() -> Result<(), InvalidPolicy> {
        let mut budget = ThrottleBudget::new(Policy {
            per_tenant: 1,
            ..POLICY
        })?;
        let mut pending = ["a", "c", "a", "b", "a"];
        for id in ["a", "b", "c", "a", "b", "c"] {
            let slot = budget.try_acquire(&pending, 0).expect("one free slot");
            assert_eq!(slot.mailbox(), id);
            pending.reverse();
            assert!(budget.try_acquire(&pending, 0).is_none());
            assert!(budget.finish(slot, Outcome::Success, 0).is_ok());
        }
        Ok(())
    }

    #[test]
    fn mailbox_busy_skips_only_that_mailbox_and_ignores_stale_success() -> Result<(), InvalidPolicy>
    {
        let mut budget = ThrottleBudget::new(POLICY)?;
        let first = take(&mut budget, "a", 0);
        let late = take(&mut budget, "a", 0);
        assert!(budget.finish(first, busy(Some(25)), 10).is_ok());
        for id in ["b", "c", "b", "c"] {
            let slot = budget.try_acquire(&["a", "b", "c"], 11).expect("healthy");
            assert_eq!(slot.mailbox(), id);
            assert!(budget.finish(slot, Outcome::Success, 11).is_ok());
        }
        assert_eq!(budget.remaining_ms("a", 34), 1);
        assert!(budget.try_acquire(&["a"], 34).is_none());
        assert!(budget.finish(late, Outcome::Success, 35).is_ok());
        let probe = take(&mut budget, "a", 35);
        assert!(budget.try_acquire(&["a"], 35).is_none());
        assert!(budget.finish(probe, Outcome::Success, 36).is_ok());
        let a = take(&mut budget, "a", 36);
        let b = take(&mut budget, "a", 36);
        assert!(budget.finish(a, Outcome::Success, 36).is_ok());
        assert!(budget.finish(b, Outcome::Success, 36).is_ok());
        Ok(())
    }

    #[test]
    fn tenant_busy_blocks_peers_then_recovers_one_slot_per_success() -> Result<(), InvalidPolicy> {
        let mut budget = ThrottleBudget::new(POLICY)?;
        let a = take(&mut budget, "a", 1);
        let outcome = Outcome::ServerBusy {
            scope: Scope::Tenant,
            back_off_milliseconds: Some(0),
        };
        assert!(budget.finish(a, outcome, 2).is_ok());
        assert_eq!(budget.remaining_ms("b", 2), 10);
        assert!(budget.try_acquire(&["a", "b"], 11).is_none());
        let b = take(&mut budget, "b", 12);
        assert!(budget.try_acquire(&["c"], 12).is_none());
        assert!(budget.finish(b, Outcome::Success, 12).is_ok());
        assert_eq!(budget.tenant.limit, 2);
        let c = take(&mut budget, "c", 12);
        assert!(budget.finish(c, Outcome::Success, 12).is_ok());
        assert_eq!(budget.tenant.limit, POLICY.per_tenant);
        Ok(())
    }

    #[test]
    fn missing_hints_double_to_ceiling_and_success_resets_backoff() -> Result<(), InvalidPolicy> {
        let mut budget = ThrottleBudget::new(POLICY)?;
        for (now, delay) in [(0, 10), (10, 20), (30, 40), (70, 50), (120, 50)] {
            let slot = take(&mut budget, "a", now);
            assert!(budget.finish(slot, busy(None), now).is_ok());
            assert_eq!(budget.remaining_ms("a", now), delay);
        }
        let slot = take(&mut budget, "a", 170);
        assert!(budget.finish(slot, Outcome::Success, 170).is_ok());
        let slot = take(&mut budget, "a", 171);
        assert!(budget.finish(slot, busy(None), 171).is_ok());
        assert_eq!(budget.remaining_ms("a", 171), 10);
        Ok(())
    }

    #[test]
    fn overlapping_hints_cannot_shorten_wait_or_credit_rollback() -> Result<(), InvalidPolicy> {
        let mut budget = ThrottleBudget::new(POLICY)?;
        let a = take(&mut budget, "a", 100);
        let b = take(&mut budget, "a", 100);
        assert!(budget.finish(a, busy(Some(u64::MAX)), 100).is_ok());
        assert_eq!(budget.remaining_ms("a", 0), 50);
        assert!(budget.try_acquire(&["a"], 110).is_none());
        assert!(budget.finish(b, busy(Some(1)), 1).is_ok());
        assert!(budget.try_acquire(&["a"], 0).is_none());
        assert_eq!(budget.remaining_ms("a", 149), 1);
        let slot = take(&mut budget, "a", 150);
        assert!(budget.finish(slot, busy(Some(1)), 150).is_ok());
        assert_eq!(budget.remaining_ms("a", 150), 10);
        Ok(())
    }

    #[test]
    fn both_cooldowns_must_expire() -> Result<(), InvalidPolicy> {
        let mut budget = ThrottleBudget::new(POLICY)?;
        let a = take(&mut budget, "a", 0);
        let b = take(&mut budget, "b", 0);
        assert!(budget.finish(a, busy(Some(40)), 0).is_ok());
        let tenant_busy = Outcome::ServerBusy {
            scope: Scope::Tenant,
            back_off_milliseconds: Some(15),
        };
        assert!(budget.finish(b, tenant_busy, 5).is_ok());
        assert_eq!(budget.remaining_ms("a", 5), 35);
        assert_eq!(budget.remaining_ms("b", 5), 15);
        let b = take(&mut budget, "b", 20);
        assert!(budget.finish(b, Outcome::Success, 20).is_ok());
        assert!(budget.try_acquire(&["a"], 39).is_none());
        let a = take(&mut budget, "a", 40);
        assert!(budget.finish(a, Outcome::Success, 40).is_ok());
        Ok(())
    }

    #[test]
    fn foreign_slot_cannot_affect_a_matching_mailbox() -> Result<(), InvalidPolicy> {
        let mut left = ThrottleBudget::new(POLICY)?;
        let mut right = ThrottleBudget::new(POLICY)?;
        let a = take(&mut left, "a", 0);
        let b = take(&mut right, "a", 0);
        let a = right.finish(a, busy(None), 1).expect_err("foreign slot");
        assert_eq!(right.remaining_ms("a", 1), 0);
        assert_eq!(right.tenant.in_flight, 1);
        assert!(left.finish(a, Outcome::Success, 1).is_ok());
        assert!(right.finish(b, Outcome::Success, 1).is_ok());
        Ok(())
    }

    #[test]
    fn maximum_counters_and_unrepresentable_deadlines_never_wrap() -> Result<(), InvalidPolicy> {
        let mut budget = ThrottleBudget::new(Policy {
            per_tenant: usize::MAX,
            per_mailbox: usize::MAX,
            max_backoff_ms: u64::MAX,
            ..POLICY
        })?;
        budget.tenant.in_flight = usize::MAX;
        assert!(budget.try_acquire(&["a"], 0).is_none());
        budget.tenant.in_flight = 0;
        let a = take(&mut budget, "a", 0);
        assert!(budget.finish(a, Outcome::Success, 0).is_ok());
        assert_eq!(budget.tenant.limit, usize::MAX);

        let a = take(&mut budget, "a", 0);
        assert!(budget.finish(a, busy(Some(u64::MAX)), 0).is_ok());
        let a = take(&mut budget, "a", u64::MAX);
        assert!(budget.finish(a, busy(None), u64::MAX).is_ok());
        assert_eq!(budget.remaining_ms("a", u64::MAX), u64::MAX);
        assert!(budget.try_acquire(&["a"], u64::MAX).is_none());
        Ok(())
    }
}
