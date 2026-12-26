//! Item batches for one authorized primary and its Online Archive. Resolve the
//! policy, directory, item revisions and effective holds from live data. Times
//! are UTC Unix seconds. Recheck admission under lock before copying anything.
//! A plan reserves no space and never suffices to remove a source.
#![forbid(unsafe_code)]

use crate::archive_mailbox_policy::{
    ArchiveMailbox, Binding, Error as ArchiveError, Mailbox, SourceAction, State,
};
use crate::recoverable_items::Hold;
use std::collections::HashMap;

/// Local work limits, matching the recovery item count and import byte budget.
pub const MAX_BATCH_ITEMS: usize = 256;
pub const MAX_BATCH_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    pub max_batch_items: usize,
    pub max_batch_bytes: u64,
    /// Additional writable bytes to leave in both logical and confirmed space.
    pub min_headroom_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Attempt {
    pub binding: Binding,
    /// Unique server-assigned identifier for this batch.
    pub operation_id: [u8; 16],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Item {
    pub mailbox: Mailbox,
    pub message_id: i64,
    pub revision: u64,
    pub bytes: u64,
    /// Earliest copy time from the effective archive policy.
    pub eligible_at: i64,
    /// Only Some(Hold::None) confirms that the source is clear.
    pub hold: Option<Hold>,
}

/// Independently read evidence of a still-present, hold-preserving copy and
/// its durable audit entry. A pending or uncertain commit supplies no receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditedCopy {
    pub attempt: Attempt,
    pub source: Item,
    pub archive_message_id: i64,
    pub audit_id: i64,
    pub committed_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidOperation,
    InvalidPolicy,
    InvalidTime,
    NotDue,
    InvalidItem,
    DuplicateItem,
    UnknownHold,
    BatchCount,
    BatchBytes,
    Overflow,
    InsufficientHeadroom,
    AllocationFailed,
    Archive(ArchiveError),
    StaleSource,
    UnconfirmedCopy,
}

#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub struct Plan {
    attempt: Attempt,
    evaluated_at: i64,
    items: HashMap<i64, Item>,
    pub batch_bytes: u64,
    pub projected_archive_bytes: u64,
}

/// Admit the whole batch or none of it. Held items still consume their full
/// size in the archive and must be copied with their protection intact.
pub fn plan(
    primary: Mailbox,
    live: &ArchiveMailbox,
    policy: Policy,
    attempt: Attempt,
    items: &[Item],
    now: i64,
) -> Result<Plan, Error> {
    if now < 0 {
        return Err(Error::InvalidTime);
    }
    if attempt.binding != live.binding
        || policy.binding != live.binding
        || primary != live.binding.primary
    {
        return Err(Error::InvalidScope);
    }
    if attempt.operation_id == [0; 16] {
        return Err(Error::InvalidOperation);
    }
    if !(1..=MAX_BATCH_ITEMS).contains(&policy.max_batch_items)
        || !(1..=MAX_BATCH_BYTES).contains(&policy.max_batch_bytes)
    {
        return Err(Error::InvalidPolicy);
    }
    // Validate the directory binding and active store before inspecting rows.
    live.plan_expansion(primary, 0).map_err(Error::Archive)?;
    if items.is_empty() || items.len() > policy.max_batch_items {
        return Err(Error::BatchCount);
    }

    let mut sources = HashMap::new();
    sources
        .try_reserve(items.len())
        .map_err(|_| Error::AllocationFailed)?;
    let mut batch_bytes = 0_u64;
    for &item in items {
        if item.mailbox != primary {
            return Err(Error::InvalidScope);
        }
        if item.message_id <= 0 || item.revision == 0 || item.bytes == 0 {
            return Err(Error::InvalidItem);
        }
        if item.eligible_at < 0 {
            return Err(Error::InvalidTime);
        }
        if item.eligible_at > now {
            return Err(Error::NotDue);
        }
        item.hold.ok_or(Error::UnknownHold)?;
        if sources.insert(item.message_id, item).is_some() {
            return Err(Error::DuplicateItem);
        }
        batch_bytes = batch_bytes.checked_add(item.bytes).ok_or(Error::Overflow)?;
    }
    if batch_bytes > policy.max_batch_bytes {
        return Err(Error::BatchBytes);
    }
    if batch_bytes > live.primary_used_bytes {
        return Err(Error::InvalidItem);
    }

    // Check the inclusive receive threshold with the reserve included.
    // A proposed expansion is never spendable.
    let required = batch_bytes
        .checked_add(policy.min_headroom_bytes)
        .ok_or(Error::Overflow)?;
    live.plan_expansion(primary, required)
        .map_err(Error::Archive)?;
    let projected_archive_bytes = live
        .archive_used_bytes
        .checked_add(batch_bytes)
        .ok_or(Error::Overflow)?;
    if live
        .capacity_bytes
        .checked_sub(projected_archive_bytes)
        .is_none_or(|free| free < policy.min_headroom_bytes)
    {
        return Err(Error::InsufficientHeadroom);
    }
    Ok(Plan {
        attempt,
        evaluated_at: now,
        items: sources,
        batch_bytes,
        projected_archive_bytes,
    })
}

impl Plan {
    /// Check each original under the removal lock. Retain on every error.
    /// The reducer must audit any removal in the same transaction.
    pub fn source_action(
        &self,
        primary: Mailbox,
        live: &ArchiveMailbox,
        current: Item,
        receipt: Option<AuditedCopy>,
        now: i64,
    ) -> Result<SourceAction, Error> {
        if now < self.evaluated_at {
            return Err(Error::InvalidTime);
        }
        if live.binding != self.attempt.binding || current.mailbox != primary {
            return Err(Error::InvalidScope);
        }
        // Primary cleanup consumes no archive quota, even if limits fell after the copy.
        if primary != live.binding.primary {
            return Err(Error::Archive(ArchiveError::InvalidScope));
        }
        match live.state {
            State::Active => {}
            State::Disabled => return Err(Error::Archive(ArchiveError::Disabled)),
            State::Revoked => return Err(Error::Archive(ArchiveError::Revoked)),
            State::Unprovisioned => return Err(Error::Archive(ArchiveError::Unprovisioned)),
        }
        let original = self
            .items
            .get(&current.message_id)
            .ok_or(Error::StaleSource)?;
        // A changed hold can only tighten the original decision.
        if current.bytes > live.primary_used_bytes
            || current.revision != original.revision
            || current.bytes != original.bytes
            || current.eligible_at != original.eligible_at
        {
            return Err(Error::StaleSource);
        }
        let hold = current.hold.ok_or(Error::UnknownHold)?;
        let copy = receipt.ok_or(Error::UnconfirmedCopy)?;
        if !(self.evaluated_at..=now).contains(&copy.committed_at) {
            return Err(Error::InvalidTime);
        }
        if copy.attempt != self.attempt
            || copy.source != *original
            || copy.archive_message_id <= 0
            || copy.audit_id <= 0
            || current.bytes > live.archive_used_bytes
        {
            return Err(Error::UnconfirmedCopy);
        }
        if original.hold != Some(Hold::None) || hold != Hold::None {
            return Ok(SourceAction::Retain);
        }
        Ok(SourceAction::Remove)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_mailbox_policy::AutoExpand;
    use crate::mailbox_quota::{MailboxQuotas, Thresholds};

    const PRIMARY: Mailbox = Mailbox {
        tenant_id: 1,
        mailbox_id: 2,
    };
    const ARCHIVE: Mailbox = Mailbox {
        mailbox_id: 3,
        ..PRIMARY
    };
    const FOREIGN: Mailbox = Mailbox {
        tenant_id: 4,
        ..PRIMARY
    };
    const BINDING: Binding = Binding {
        primary: PRIMARY,
        archive: ARCHIVE,
        generation: 1,
    };
    const ATTEMPT: Attempt = Attempt {
        binding: BINDING,
        operation_id: [1; 16],
    };
    const POLICY: Policy = Policy {
        binding: BINDING,
        max_batch_items: 2,
        max_batch_bytes: 10,
        min_headroom_bytes: 10,
    };
    const ITEM: Item = Item {
        mailbox: PRIMARY,
        message_id: 5,
        revision: 1,
        bytes: 6,
        eligible_at: 0,
        hold: Some(Hold::None),
    };
    const SECOND: Item = Item {
        message_id: 6,
        bytes: 4,
        eligible_at: 10,
        ..ITEM
    };
    const COPY: AuditedCopy = AuditedCopy {
        attempt: ATTEMPT,
        source: ITEM,
        archive_message_id: 7,
        audit_id: 8,
        committed_at: 11,
    };

    fn active() -> ArchiveMailbox {
        let closed = Thresholds::new(0, 0, 0).expect("closed store");
        ArchiveMailbox {
            binding: BINDING,
            state: State::Active,
            quotas: MailboxQuotas {
                primary: closed,
                in_place_archive: Thresholds::new(80, 90, 101).expect("ordered limits"),
                recoverable_items: closed,
            },
            primary_used_bytes: 100,
            archive_used_bytes: 80,
            capacity_bytes: 100,
            auto_expand: None,
        }
    }

    #[test]
    fn requires_matching_authority_policy_directory_and_attempt() {
        let live = active();
        let check = |primary, policy, attempt| plan(primary, &live, policy, attempt, &[ITEM], 0);
        assert_eq!(check(FOREIGN, POLICY, ATTEMPT), Err(Error::InvalidScope));
        assert_eq!(
            check(
                PRIMARY,
                POLICY,
                Attempt {
                    operation_id: [0; 16],
                    ..ATTEMPT
                }
            ),
            Err(Error::InvalidOperation)
        );
        for binding in [
            Binding {
                primary: ARCHIVE,
                ..BINDING
            },
            Binding {
                archive: Mailbox {
                    mailbox_id: 9,
                    ..ARCHIVE
                },
                ..BINDING
            },
            Binding {
                generation: 2,
                ..BINDING
            },
        ] {
            assert_eq!(
                check(PRIMARY, Policy { binding, ..POLICY }, ATTEMPT),
                Err(Error::InvalidScope)
            );
            assert_eq!(
                check(PRIMARY, POLICY, Attempt { binding, ..ATTEMPT }),
                Err(Error::InvalidScope)
            );
        }
    }

    #[test]
    fn even_matching_inputs_cannot_target_an_invalid_or_inactive_archive() {
        for binding in [
            Binding {
                archive: FOREIGN,
                ..BINDING
            },
            Binding {
                archive: PRIMARY,
                ..BINDING
            },
            Binding {
                archive: Mailbox {
                    mailbox_id: 0,
                    ..ARCHIVE
                },
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ] {
            let live = ArchiveMailbox {
                binding,
                ..active()
            };
            let policy = Policy { binding, ..POLICY };
            let attempt = Attempt { binding, ..ATTEMPT };
            assert_eq!(
                plan(PRIMARY, &live, policy, attempt, &[ITEM], 0),
                Err(Error::Archive(ArchiveError::InvalidScope))
            );
            assert_eq!(
                plan(PRIMARY, &live, policy, attempt, &[], 0),
                Err(Error::Archive(ArchiveError::InvalidScope))
            );
        }
        for (state, error) in [
            (State::Disabled, ArchiveError::Disabled),
            (State::Revoked, ArchiveError::Revoked),
            (State::Unprovisioned, ArchiveError::Unprovisioned),
        ] {
            let live = ArchiveMailbox {
                state,
                archive_used_bytes: 0,
                ..active()
            };
            assert_eq!(
                plan(PRIMARY, &live, POLICY, ATTEMPT, &[ITEM], 0),
                Err(Error::Archive(error))
            );
        }
    }

    #[test]
    fn validates_caps_before_empty_batches_and_rejects_partial_admission() {
        let check = |policy, items: &[Item]| plan(PRIMARY, &active(), policy, ATTEMPT, items, 10);
        for policy in [
            Policy {
                max_batch_items: 0,
                ..POLICY
            },
            Policy {
                max_batch_items: MAX_BATCH_ITEMS + 1,
                ..POLICY
            },
            Policy {
                max_batch_bytes: 0,
                ..POLICY
            },
            Policy {
                max_batch_bytes: MAX_BATCH_BYTES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(check(policy, &[]), Err(Error::InvalidPolicy));
        }
        assert_eq!(check(POLICY, &[]), Err(Error::BatchCount));
        assert_eq!(check(POLICY, &[ITEM, SECOND, ITEM]), Err(Error::BatchCount));
        assert_eq!(check(POLICY, &[ITEM, ITEM]), Err(Error::DuplicateItem));
        for (last, error) in [
            (Item { bytes: 5, ..SECOND }, Error::BatchBytes),
            (
                Item {
                    bytes: u64::MAX,
                    ..SECOND
                },
                Error::Overflow,
            ),
            (Item { bytes: 0, ..SECOND }, Error::InvalidItem),
            (
                Item {
                    message_id: 0,
                    ..SECOND
                },
                Error::InvalidItem,
            ),
            (
                Item {
                    revision: 0,
                    ..SECOND
                },
                Error::InvalidItem,
            ),
            (
                Item {
                    mailbox: FOREIGN,
                    ..SECOND
                },
                Error::InvalidScope,
            ),
            (
                Item {
                    mailbox: ARCHIVE,
                    ..SECOND
                },
                Error::InvalidScope,
            ),
            (
                Item {
                    hold: None,
                    ..SECOND
                },
                Error::UnknownHold,
            ),
            (
                Item {
                    eligible_at: -1,
                    ..SECOND
                },
                Error::InvalidTime,
            ),
            (
                Item {
                    eligible_at: 11,
                    ..SECOND
                },
                Error::NotDue,
            ),
        ] {
            assert_eq!(check(POLICY, &[ITEM, last]), Err(error));
        }
        assert_eq!(
            plan(PRIMARY, &active(), POLICY, ATTEMPT, &[ITEM], -1),
            Err(Error::InvalidTime)
        );
    }

    #[test]
    fn exact_caps_charge_held_copies_and_reserve_only_confirmed_space() -> Result<(), Error> {
        let mut live = active();
        live.auto_expand = Some(AutoExpand {
            headroom_bytes: 10,
            chunk_bytes: 50,
            max_bytes: 200,
        });
        let items = [
            ITEM,
            Item {
                hold: Some(Hold::Discovery),
                ..SECOND
            },
        ];
        let check =
            |live: &ArchiveMailbox, policy| plan(PRIMARY, live, policy, ATTEMPT, &items, 10);
        let admitted = check(&live, POLICY)?;
        assert_eq!(
            (admitted.batch_bytes, admitted.projected_archive_bytes),
            (10, 90)
        );
        assert_eq!(live.archive_used_bytes, 80);
        live.capacity_bytes = 99;
        assert_eq!(check(&live, POLICY), Err(Error::InsufficientHeadroom));
        live.capacity_bytes = 89;
        assert_eq!(
            check(
                &live,
                Policy {
                    min_headroom_bytes: 0,
                    ..POLICY
                }
            ),
            Err(Error::InsufficientHeadroom)
        );
        live.capacity_bytes = 150;
        live.archive_used_bytes = 81;
        assert_eq!(
            check(&live, POLICY),
            Err(Error::Archive(ArchiveError::ArchiveFull))
        );
        live.archive_used_bytes = 91;
        assert_eq!(
            check(
                &live,
                Policy {
                    min_headroom_bytes: 0,
                    ..POLICY
                }
            ),
            Err(Error::Archive(ArchiveError::ArchiveFull))
        );
        Ok(())
    }

    #[test]
    fn inconsistent_usage_and_overflow_fail_closed() {
        let mut live = active();
        let check =
            |live: &ArchiveMailbox, policy| plan(PRIMARY, live, policy, ATTEMPT, &[ITEM], 0);
        assert_eq!(
            check(
                &live,
                Policy {
                    min_headroom_bytes: u64::MAX,
                    ..POLICY
                }
            ),
            Err(Error::Overflow)
        );
        live.archive_used_bytes = 101;
        assert_eq!(
            check(&live, POLICY),
            Err(Error::Archive(ArchiveError::InvalidCapacity))
        );
        live.capacity_bytes = u64::MAX;
        live.archive_used_bytes = u64::MAX - 1;
        live.quotas.in_place_archive = Thresholds::new(80, 90, u64::MAX).expect("high limit");
        assert_eq!(
            check(&live, POLICY),
            Err(Error::Archive(ArchiveError::Overflow))
        );
        live.primary_used_bytes = 5;
        assert_eq!(check(&live, POLICY), Err(Error::InvalidItem));
    }

    #[test]
    fn holds_at_copy_or_cleanup_lock_the_source_even_with_an_audit() -> Result<(), Error> {
        let live = active();
        let admit = |item| plan(PRIMARY, &live, POLICY, ATTEMPT, &[item], 10);
        let clear = admit(ITEM)?;
        for hold in [Hold::Discovery, Hold::Litigation] {
            let held = Item {
                hold: Some(hold),
                ..ITEM
            };
            let locked = admit(held)?;
            let receipt = AuditedCopy {
                source: held,
                ..COPY
            };
            for current in [held, ITEM] {
                assert_eq!(
                    locked.source_action(PRIMARY, &live, current, Some(receipt), 11),
                    Ok(SourceAction::Retain)
                );
            }
            assert_eq!(
                clear.source_action(PRIMARY, &live, held, Some(COPY), 11),
                Ok(SourceAction::Retain)
            );
        }
        assert_eq!(
            clear.source_action(PRIMARY, &live, Item { hold: None, ..ITEM }, Some(COPY), 11),
            Err(Error::UnknownHold)
        );
        Ok(())
    }

    #[test]
    fn quota_drop_blocks_new_copies_but_not_audited_cleanup() -> Result<(), Error> {
        let mut live = active();
        let admitted = plan(PRIMARY, &live, POLICY, ATTEMPT, &[ITEM], 10)?;
        live.archive_used_bytes = admitted.projected_archive_bytes;
        live.quotas.in_place_archive = Thresholds::new(70, 75, 80).expect("reduced limits");
        assert_eq!(
            plan(PRIMARY, &live, POLICY, ATTEMPT, &[SECOND], 11),
            Err(Error::Archive(ArchiveError::ArchiveFull))
        );
        assert_eq!(
            admitted.source_action(PRIMARY, &live, ITEM, Some(COPY), 11),
            Ok(SourceAction::Remove)
        );
        assert_eq!(
            admitted.source_action(PRIMARY, &live, ITEM, None, 11),
            Err(Error::UnconfirmedCopy)
        );
        Ok(())
    }

    #[test]
    fn cleanup_requires_current_scope_revision_and_exact_audited_commit() -> Result<(), Error> {
        let mut live = active();
        let admitted = plan(PRIMARY, &live, POLICY, ATTEMPT, &[ITEM], 10)?;
        let check =
            |current, receipt, now| admitted.source_action(PRIMARY, &live, current, receipt, now);
        assert_eq!(check(ITEM, Some(COPY), 11), Ok(SourceAction::Remove));
        assert_eq!(check(ITEM, None, 11), Err(Error::UnconfirmedCopy));
        assert_eq!(check(ITEM, Some(COPY), -1), Err(Error::InvalidTime));
        for committed_at in [-1, 9, 12] {
            assert_eq!(
                check(
                    ITEM,
                    Some(AuditedCopy {
                        committed_at,
                        ..COPY
                    }),
                    11
                ),
                Err(Error::InvalidTime)
            );
        }
        let other = Attempt {
            operation_id: [2; 16],
            ..ATTEMPT
        };
        for receipt in [
            AuditedCopy {
                attempt: other,
                ..COPY
            },
            AuditedCopy {
                archive_message_id: 0,
                ..COPY
            },
            AuditedCopy {
                audit_id: 0,
                ..COPY
            },
            AuditedCopy {
                source: SECOND,
                ..COPY
            },
        ] {
            assert_eq!(check(ITEM, Some(receipt), 11), Err(Error::UnconfirmedCopy));
        }
        for changed in [
            SECOND,
            Item {
                revision: 2,
                ..ITEM
            },
            Item { bytes: 5, ..ITEM },
        ] {
            assert_eq!(check(changed, Some(COPY), 11), Err(Error::StaleSource));
        }
        let cleanup =
            |live: &ArchiveMailbox| admitted.source_action(PRIMARY, live, ITEM, Some(COPY), 11);
        let foreign = Item {
            mailbox: FOREIGN,
            ..ITEM
        };
        assert_eq!(
            admitted.source_action(FOREIGN, &live, foreign, Some(COPY), 11),
            Err(Error::Archive(ArchiveError::InvalidScope))
        );
        live.archive_used_bytes = 0;
        assert_eq!(cleanup(&live), Err(Error::UnconfirmedCopy));
        for (state, error) in [
            (State::Disabled, ArchiveError::Disabled),
            (State::Revoked, ArchiveError::Revoked),
            (State::Unprovisioned, ArchiveError::Unprovisioned),
        ] {
            live.state = state;
            assert_eq!(cleanup(&live), Err(Error::Archive(error)));
        }
        live.binding.generation = 2;
        assert_eq!(cleanup(&live), Err(Error::InvalidScope));
        Ok(())
    }
}
