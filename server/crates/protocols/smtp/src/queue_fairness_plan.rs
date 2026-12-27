//! Pure scheduling for a trusted snapshot of pending and deferred outbound work.
//! Include candidates from every competing tenant, even with a one-slot batch.
//! An oldest-N query across tenants can starve a tenant before this planner runs.
//! Each work ID must identify one independently claimable, single-domain unit.
//! The caller owns claims, settlement, domain history and cursor persistence.
//! Times are Unix seconds. No envelope, headers or peer text enter diagnostics.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};

/// Applies independently to queue entries and domain histories.
pub const MAX_SNAPSHOT: usize = 4096;
pub const MAX_BATCH: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Delivery slots available this tick. Terminal decisions use no slots.
    pub batch_size: usize,
    /// First deferral delay. Each consecutive deferral doubles this value.
    pub base_delay_secs: u64,
    /// Inclusive of jitter.
    pub max_delay_secs: u64,
    /// Add at most one base interval so successive delays never decrease.
    pub max_jitter_secs: u64,
    /// Measured from initial enqueue, including time spent deferred.
    pub max_age_secs: u64,
    pub poison_threshold: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueKey {
    pub tenant_id: i64,
    pub queue_id: i64,
}

#[derive(Clone, Copy)]
pub struct Entry<'a> {
    pub key: QueueKey,
    pub recipient_domain: &'a str,
    pub queued_at: u64,
    /// Existing per-message floor, including any administrative delay.
    pub next_attempt_at: u64,
    /// Consecutive failures attributable to this message alone (e.g. corrupt
    /// content). Exclude transport outages and temporary SMTP refusals.
    pub poison_failures: u32,
}

/// One record per tenant and destination with an outstanding failure streak.
/// Omit on success. New messages to the same destination share the cooldown.
#[derive(Clone, Copy)]
pub struct DomainDeferral<'a> {
    pub tenant_id: i64,
    pub recipient_domain: &'a str,
    pub last_deferred_at: u64,
    pub consecutive_deferrals: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Deferred {
    pub key: QueueKey,
    /// Re-evaluate at this time, including when expiry precedes the retry.
    pub reconsider_at: u64,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// One turn per ready tenant per round, oldest first within each tenant.
    /// Due rows beyond the batch remain eligible immediately.
    pub dispatch: Vec<QueueKey>,
    pub deferred: Vec<Deferred>,
    pub bounce: Vec<QueueKey>,
    pub quarantine: Vec<QueueKey>,
    /// Pass back as `after_tenant` on the next tick. Preserved on idle ticks.
    pub next_after_tenant: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    InvalidPolicy,
    SnapshotTooLarge,
    InvalidTenant,
    InvalidDomain,
    InvalidEntry,
    DuplicateQueueId,
    InvalidDeferral,
    DuplicateDeferral,
    TimeOverflow,
}

// Match outbound connector DNS labels, folding case and one DNS root dot.
fn destination(tenant: i64, name: &str) -> Result<(i64, String), PlanError> {
    if tenant <= 0 {
        return Err(PlanError::InvalidTenant);
    }
    let host = name.strip_suffix('.').unwrap_or(name);
    if host.len() > 253
        || host
            .rsplit_once('.')
            .map_or(host, |(_, tld)| tld)
            .bytes()
            .all(|b| b.is_ascii_digit())
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(PlanError::InvalidDomain);
    }
    Ok((tenant, host.to_ascii_lowercase()))
}

impl Policy {
    fn validate(self) -> Result<(), PlanError> {
        if !(1..=MAX_BATCH).contains(&self.batch_size)
            || self.base_delay_secs == 0
            || self.base_delay_secs > self.max_delay_secs
            || self.max_jitter_secs > self.base_delay_secs
            || self.max_age_secs == 0
            || self.poison_threshold == 0
        {
            return Err(PlanError::InvalidPolicy);
        }
        Ok(())
    }

    fn retry_at(self, key: &(i64, String), history: DomainDeferral<'_>) -> Result<u64, PlanError> {
        let exponent = history
            .consecutive_deferrals
            .checked_sub(1)
            .ok_or(PlanError::InvalidDeferral)?;
        // Overflow of the exponential means the mathematical delay exceeds
        // the cap. Overflow of an absolute timestamp must reject the plan.
        let delay = 1u64
            .checked_shl(exponent)
            .and_then(|factor| self.base_delay_secs.checked_mul(factor))
            .unwrap_or(self.max_delay_secs)
            .min(self.max_delay_secs);
        let room = self
            .max_delay_secs
            .checked_sub(delay)
            .ok_or(PlanError::InvalidPolicy)?;
        let jitter_cap = room.min(self.max_jitter_secs);
        // Fixed keys ensure repeated plans for this event never slide its deadline.
        let mut hash = DefaultHasher::new();
        (key, history.last_deferred_at, exponent).hash(&mut hash);
        let jitter = jitter_cap
            .checked_add(1)
            .and_then(|range| hash.finish().checked_rem(range))
            .ok_or(PlanError::InvalidPolicy)?;
        history
            .last_deferred_at
            .checked_add(delay)
            .and_then(|time| time.checked_add(jitter))
            .ok_or(PlanError::TimeOverflow)
    }
}

/// Validate the entire snapshot before returning any work. Quarantine wins
/// over expiry so a poison message cannot re-enter processing through a bounce.
/// Both terminal outcomes take precedence over future retry times.
pub fn plan(
    policy: Policy,
    now: u64,
    after_tenant: Option<i64>,
    entries: &[Entry<'_>],
    deferrals: &[DomainDeferral<'_>],
) -> Result<Plan, PlanError> {
    policy.validate()?;
    if entries.len() > MAX_SNAPSHOT || deferrals.len() > MAX_SNAPSHOT {
        return Err(PlanError::SnapshotTooLarge);
    }
    if after_tenant.is_some_and(|tenant| tenant <= 0) {
        return Err(PlanError::InvalidTenant);
    }
    let mut deadlines = BTreeMap::new();
    for &history in deferrals {
        if history.last_deferred_at > now {
            return Err(PlanError::InvalidDeferral);
        }
        let key = destination(history.tenant_id, history.recipient_domain)?;
        let deadline = policy.retry_at(&key, history)?;
        if deadlines.insert(key, deadline).is_some() {
            return Err(PlanError::DuplicateDeferral);
        }
    }

    // Global queue IDs give terminal and deferred decisions a stable order.
    let mut by_id = BTreeMap::new();
    for entry in entries {
        if entry.key.queue_id <= 0
            || entry.queued_at > now
            || entry.next_attempt_at < entry.queued_at
        {
            return Err(PlanError::InvalidEntry);
        }
        if by_id.insert(entry.key.queue_id, entry).is_some() {
            return Err(PlanError::DuplicateQueueId);
        }
    }

    let mut result = Plan {
        next_after_tenant: after_tenant,
        ..Plan::default()
    };
    let mut ready = BTreeMap::<_, BTreeSet<_>>::new();
    for entry in by_id.into_values() {
        let key = entry.key;
        let domain = destination(key.tenant_id, entry.recipient_domain)?;
        let expires = entry
            .queued_at
            .checked_add(policy.max_age_secs)
            .ok_or(PlanError::TimeOverflow)?;
        let due = entry
            .next_attempt_at
            .max(deadlines.get(&domain).copied().unwrap_or(0));
        if entry.poison_failures >= policy.poison_threshold {
            result.quarantine.push(key);
        } else if now >= expires {
            result.bounce.push(key);
        } else if due > now {
            result.deferred.push(Deferred {
                key,
                reconsider_at: due.min(expires),
            });
        } else {
            // Sort tenants after the cursor first, wrapping even if it disappeared.
            let wrap = after_tenant.is_some_and(|last| key.tenant_id <= last);
            ready
                .entry((wrap, key.tenant_id))
                .or_default()
                .insert((entry.queued_at, key.queue_id));
        }
    }

    let mut turns: VecDeque<_> = ready.into_iter().collect();
    while result.dispatch.len() < policy.batch_size {
        let Some((turn @ (_, tenant_id), mut queue)) = turns.pop_front() else {
            break;
        };
        if let Some((_, queue_id)) = queue.pop_first() {
            result.dispatch.push(QueueKey {
                tenant_id,
                queue_id,
            });
            result.next_after_tenant = Some(tenant_id);
        }
        if !queue.is_empty() {
            turns.push_back((turn, queue));
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        batch_size: 10,
        base_delay_secs: 10,
        max_delay_secs: 100,
        max_jitter_secs: 0,
        max_age_secs: 1000,
        poison_threshold: 3,
    };

    fn entry(tenant_id: i64, queue_id: i64, queued_at: u64) -> Entry<'static> {
        Entry {
            key: QueueKey {
                tenant_id,
                queue_id,
            },
            recipient_domain: "example.org",
            queued_at,
            next_attempt_at: queued_at,
            poison_failures: 0,
        }
    }

    fn history(consecutive_deferrals: u32) -> DomainDeferral<'static> {
        DomainDeferral {
            tenant_id: 1,
            recipient_domain: "EXAMPLE.Org.",
            last_deferred_at: 100,
            consecutive_deferrals,
        }
    }

    #[test]
    fn round_robin_is_work_conserving_and_fifo_with_stable_ties() {
        let mut rows = [
            entry(1, 3, 1),
            entry(3, 4, 100),
            entry(1, 1, 2),
            entry(2, 5, 99),
            entry(1, 2, 1),
            entry(2, 6, 100),
        ];
        let result = plan(POLICY, 100, None, &rows, &[]).unwrap();
        assert_eq!(
            result
                .dispatch
                .iter()
                .map(|key| key.queue_id)
                .collect::<Vec<_>>(),
            [2, 5, 4, 3, 6, 1]
        );
        rows.reverse();
        assert_eq!(plan(POLICY, 100, None, &rows, &[]).unwrap(), result);
    }

    #[test]
    fn a_full_snapshot_cannot_hide_a_single_new_arrival_behind_a_backlog() {
        let policy = Policy {
            batch_size: MAX_BATCH,
            ..POLICY
        };
        let mut rows: Vec<_> = (1..MAX_SNAPSHOT)
            .map(|id| entry(1, i64::try_from(id).unwrap(), 1))
            .collect();
        let arrival = entry(2, i64::MAX, 100);
        rows.push(arrival);
        let result = plan(policy, 100, None, &rows, &[]).unwrap();
        assert_eq!(result.dispatch.len(), MAX_BATCH);
        assert_eq!(result.dispatch[1], arrival.key);
        let ids: BTreeSet<_> = result.dispatch.iter().map(|key| key.queue_id).collect();
        assert_eq!(ids.len(), MAX_BATCH);
        assert_eq!(result.next_after_tenant, Some(1));
    }

    #[test]
    fn single_slot_batches_rotate_despite_a_continuously_busy_tenant() {
        let policy = Policy {
            batch_size: 1,
            ..POLICY
        };
        let rows = [
            entry(1, 1, 1),
            entry(1, 2, 1),
            entry(2, 3, 99),
            entry(3, 4, 100),
        ];
        let mut cursor = None;
        for expected in [1, 2, 3, 1, 2, 3] {
            let result = plan(policy, 100, cursor, &rows, &[]).unwrap();
            assert_eq!(result.dispatch.len(), 1);
            assert_eq!(result.dispatch[0].tenant_id, expected);
            cursor = result.next_after_tenant;
            assert_eq!(cursor, Some(expected));
        }
        let idle = plan(policy, 100, Some(2), &[], &[]).unwrap();
        assert_eq!(idle.next_after_tenant, Some(2));
        let changed = [entry(1, 1, 1), entry(3, 2, 2)];
        let resumed = plan(policy, 100, idle.next_after_tenant, &changed, &[]).unwrap();
        assert_eq!(resumed.dispatch, [changed[1].key]);
    }

    #[test]
    fn cooldown_is_shared_only_within_the_tenant_and_canonical_domain() {
        let rows = [
            entry(1, 1, 1),
            entry(1, 2, 105),
            Entry {
                recipient_domain: "other.example",
                ..entry(1, 3, 100)
            },
            entry(2, 4, 100),
            Entry {
                next_attempt_at: 135,
                ..entry(1, 5, 1)
            },
        ];
        let result = plan(POLICY, 105, None, &rows, &[history(2)]).unwrap();
        assert_eq!(result.dispatch, [rows[2].key, rows[3].key]);
        assert_eq!(
            result.deferred,
            [
                Deferred {
                    key: rows[0].key,
                    reconsider_at: 120
                },
                Deferred {
                    key: rows[1].key,
                    reconsider_at: 120
                },
                Deferred {
                    key: rows[4].key,
                    reconsider_at: 135
                },
            ]
        );
        let due = plan(POLICY, 120, None, &rows, &[history(2)]).unwrap();
        assert_eq!(
            due.dispatch,
            [rows[0].key, rows[3].key, rows[2].key, rows[1].key]
        );
        assert_eq!(due.deferred.len(), 1);
    }

    #[test]
    fn delay_doubles_then_caps_even_for_extreme_streaks() {
        let rows = [entry(1, 1, 50)];
        for (streak, deadline) in [
            (1, 110),
            (2, 120),
            (3, 140),
            (4, 180),
            (5, 200),
            (64, 200),
            (u32::MAX, 200),
        ] {
            let result = plan(POLICY, 100, None, &rows, &[history(streak)]).unwrap();
            assert_eq!(
                result.deferred,
                [Deferred {
                    key: rows[0].key,
                    reconsider_at: deadline
                }]
            );
            assert!(result.dispatch.is_empty());
            assert!(result.quarantine.is_empty());
        }
    }

    #[test]
    fn jitter_is_repeatable_bounded_and_does_not_slide_with_now() {
        let policy = Policy {
            max_jitter_secs: 9,
            max_delay_secs: 42,
            ..POLICY
        };
        let rows = [entry(1, 1, 1)];
        let mut delays = BTreeSet::new();
        for time in 100..132 {
            let state = [DomainDeferral {
                last_deferred_at: time,
                ..history(1)
            }];
            let first = plan(policy, time, None, &rows, &state).unwrap();
            assert_eq!(plan(policy, time + 1, None, &rows, &state).unwrap(), first);
            let delay = first.deferred[0].reconsider_at - time;
            assert!((10..=19).contains(&delay));
            delays.insert(delay);
        }
        assert!(delays.len() > 1);
        let limited = plan(policy, 100, None, &rows, &[history(3)]).unwrap();
        assert!((140..=142).contains(&limited.deferred[0].reconsider_at));
    }

    #[test]
    fn expiry_and_poison_override_holds_without_spending_slots() {
        let policy = Policy {
            batch_size: 1,
            max_age_secs: 100,
            ..POLICY
        };
        let rows = [
            Entry {
                poison_failures: 3,
                ..entry(1, 1, 0)
            },
            Entry {
                next_attempt_at: 500,
                ..entry(1, 2, 0)
            },
            Entry {
                poison_failures: 4,
                ..entry(1, 3, 50)
            },
            entry(1, 4, 1),
            Entry {
                poison_failures: 2,
                ..entry(2, 5, 50)
            },
        ];
        let result = plan(policy, 100, None, &rows, &[history(5)]).unwrap();
        assert_eq!(result.quarantine, [rows[0].key, rows[2].key]);
        assert_eq!(result.bounce, [rows[1].key]);
        assert_eq!(
            result.deferred,
            [Deferred {
                key: rows[3].key,
                reconsider_at: 101
            }]
        );
        assert_eq!(result.dispatch, [rows[4].key]);
        let next = plan(policy, 101, None, &[rows[3]], &[history(5)]).unwrap();
        assert_eq!(next.bounce, [rows[3].key]);
    }

    #[test]
    fn invalid_or_ambiguous_input_rejects_the_whole_snapshot_without_echo() {
        let row = entry(1, 1, 50);
        let other = entry(2, 2, 50);
        let long_label = "a".repeat(64);
        let long_name = "a.".repeat(128);
        for recipient_domain in [
            "",
            "a..org",
            "a.org..",
            "-a.org",
            "a.123",
            "private@example.org",
            "Subject: private",
            "a\n.org",
            &long_label,
            &long_name,
        ] {
            let invalid = Entry {
                recipient_domain,
                ..other
            };
            let error = plan(POLICY, 100, None, &[row, invalid], &[]).unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidDomain");
        }
        let result = plan(POLICY, 100, None, &[row], &[history(1)]).unwrap();
        assert!(!format!("{result:?}").contains("example.org"));
        assert_eq!(
            plan(POLICY, 100, None, &[row, entry(2, 1, 1)], &[]),
            Err(PlanError::DuplicateQueueId)
        );
        let alias = DomainDeferral {
            recipient_domain: "example.org",
            ..history(2)
        };
        assert_eq!(
            plan(POLICY, 100, None, &[row], &[history(1), alias]),
            Err(PlanError::DuplicateDeferral)
        );
        assert_eq!(
            plan(POLICY, 100, None, &[row], &[history(0)]),
            Err(PlanError::InvalidDeferral)
        );
        assert_eq!(
            plan(POLICY, 99, None, &[row], &[history(1)]),
            Err(PlanError::InvalidDeferral)
        );
        assert_eq!(
            plan(POLICY, 49, None, &[row], &[]),
            Err(PlanError::InvalidEntry)
        );
        assert_eq!(
            plan(POLICY, 100, Some(0), &[row], &[]),
            Err(PlanError::InvalidTenant)
        );
    }

    #[test]
    fn bounds_and_absolute_time_overflow_fail_closed() {
        for policy in [
            Policy {
                batch_size: 0,
                ..POLICY
            },
            Policy {
                batch_size: MAX_BATCH + 1,
                ..POLICY
            },
            Policy {
                base_delay_secs: 0,
                ..POLICY
            },
            Policy {
                max_delay_secs: 9,
                ..POLICY
            },
            Policy {
                max_jitter_secs: 11,
                ..POLICY
            },
            Policy {
                max_age_secs: 0,
                ..POLICY
            },
            Policy {
                poison_threshold: 0,
                ..POLICY
            },
        ] {
            assert_eq!(
                plan(policy, 100, None, &[], &[]),
                Err(PlanError::InvalidPolicy)
            );
        }
        let rows = vec![entry(1, 1, 1); MAX_SNAPSHOT + 1];
        let histories = vec![history(1); MAX_SNAPSHOT + 1];
        assert_eq!(
            plan(POLICY, 100, None, &rows, &[]),
            Err(PlanError::SnapshotTooLarge)
        );
        assert_eq!(
            plan(POLICY, 100, None, &[], &histories),
            Err(PlanError::SnapshotTooLarge)
        );
        let late = DomainDeferral {
            last_deferred_at: u64::MAX,
            ..history(1)
        };
        assert_eq!(
            plan(POLICY, u64::MAX, None, &[], &[late]),
            Err(PlanError::TimeOverflow)
        );
        assert_eq!(
            plan(POLICY, u64::MAX, None, &[entry(1, 1, u64::MAX)], &[]),
            Err(PlanError::TimeOverflow)
        );
    }
}
