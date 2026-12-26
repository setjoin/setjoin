//! Single Item Recovery for one authorized mailbox, in UTC Unix seconds.
//! Callers supply complete live hold and folder lookups and resolve privileges.
//! A reducer must recheck the snapshot and authorize, apply and audit the whole
//! batch atomically. A planning receipt never attests to a committed change.
#![forbid(unsafe_code)]

use crate::mailbox_quota::{Disposition, MailboxQuotas, Store};
use crate::recoverable_items::{Event, Hold, Item, Outcome, Policy};
use std::collections::BTreeSet;

pub const MAX_BATCH_ITEMS: usize = 256;

#[derive(Clone, Copy)]
pub struct Mailbox {
    pub mailbox_id: i64,
    pub litigation_hold: bool,
    /// Positive elapsed 24-hour days. Never infer a window from a missing
    /// setting or turn a disabled (zero) sweep interval into instant expiry.
    pub retain_deleted_items_for_days: i32,
}

/// A live, writable primary-store mail folder resolved by the caller.
#[derive(Clone, Copy)]
pub struct WritableFolder {
    pub mailbox_id: i64,
    pub folder_id: i64,
}

#[derive(Clone, Copy)]
pub enum OriginalFolder {
    Available(WritableFolder),
    Deleted,
    /// Includes failed lookups and access denials.
    Unavailable,
}

#[derive(Clone, Copy)]
pub struct DeletedItem {
    pub mailbox_id: i64,
    pub message_id: i64,
    pub item: Item,
    /// True when any live eDiscovery hold matches this item.
    pub discovery_hold: bool,
    pub size_bytes: u64,
    pub original_folder: OriginalFolder,
}

#[derive(Clone, Copy)]
pub struct RestoreContext {
    /// Resolved by the Inbox role in the authorized mailbox.
    pub inbox: Option<WritableFolder>,
    pub quotas: MailboxQuotas,
    pub primary_used_bytes: u64,
}

#[derive(Clone, Copy)]
pub enum Operation {
    Purge,
    UserRestore(RestoreContext),
    AdminRestore(RestoreContext),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    InvalidBatchSize,
    InvalidScope,
    DuplicateMessage,
    InvalidWindow,
    NotRecoverable,
    InvalidDestination,
    InvalidSize,
    UsageOverflow,
    QuotaExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    Original(i64),
    Inbox(i64),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Step {
    pub message_id: i64,
    pub expires_at: i64,
    pub hold: Hold,
    pub outcome: Outcome,
    /// Present only for Restore and RestoreCopy.
    pub destination: Option<Destination>,
}

/// Only event, evaluation time and aggregate counts may enter the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditReceipt {
    pub event: Event,
    pub evaluated_at: i64,
    pub items: usize,
    pub held: usize,
    pub permanent_deletes: usize,
    pub restore_copies: usize,
    pub inbox_fallbacks: usize,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct Plan {
    pub mailbox_id: i64,
    pub steps: Vec<Step>,
    pub restore_bytes: u64,
    pub audit: AuditReceipt,
}

impl OriginalFolder {
    fn destination(
        self,
        mailbox_id: i64,
        inbox: Option<WritableFolder>,
    ) -> Result<Destination, PlanError> {
        let folder = match self {
            Self::Available(folder) => folder,
            Self::Deleted => inbox.ok_or(PlanError::InvalidDestination)?,
            Self::Unavailable => return Err(PlanError::InvalidDestination),
        };
        if folder.mailbox_id != mailbox_id || folder.folder_id <= 0 {
            return Err(PlanError::InvalidDestination);
        }
        Ok(if matches!(self, Self::Deleted) {
            Destination::Inbox(folder.folder_id)
        } else {
            Destination::Original(folder.folder_id)
        })
    }
}

/// Preserve input order. Reject the entire request on any invalid row or
/// refused restore. An in-window purge hides the item until its original
/// deadline. Holds require preservation even at or beyond that deadline.
pub fn plan(
    mailbox: Mailbox,
    operation: Operation,
    items: &[DeletedItem],
    now: i64,
) -> Result<Plan, PlanError> {
    if !(1..=MAX_BATCH_ITEMS).contains(&items.len()) {
        return Err(PlanError::InvalidBatchSize);
    }
    if mailbox.mailbox_id <= 0 {
        return Err(PlanError::InvalidScope);
    }
    let retention_seconds = u64::try_from(mailbox.retain_deleted_items_for_days)
        .ok()
        .filter(|&days| days > 0)
        .and_then(|days| days.checked_mul(86_400))
        .ok_or(PlanError::InvalidWindow)?;
    let (event, restore) = match operation {
        Operation::Purge => (Event::Purge, None),
        Operation::UserRestore(context) => (Event::UserRecover, Some(context)),
        Operation::AdminRestore(context) => (Event::AdminRecover, Some(context)),
    };

    let mut seen = BTreeSet::new();
    let mut steps = Vec::with_capacity(items.len());
    let mut restore_bytes = 0_u64;
    for row in items {
        if row.mailbox_id != mailbox.mailbox_id || row.message_id <= 0 {
            return Err(PlanError::InvalidScope);
        }
        if !seen.insert(row.message_id) {
            return Err(PlanError::DuplicateMessage);
        }
        let deleted_at = row.item.deleted_at;
        if deleted_at > now {
            return Err(PlanError::InvalidWindow);
        }
        let expires_at = deleted_at
            .checked_add_unsigned(retention_seconds)
            .ok_or(PlanError::InvalidWindow)?;
        let hold = if row.discovery_hold {
            Hold::Discovery
        } else if mailbox.litigation_hold {
            Hold::Litigation
        } else {
            Hold::None
        };
        let policy = Policy {
            single_item_recovery: true,
            retention_seconds,
            hold,
        };
        let outcome = row.item.transition(event, policy, now);
        let destination = if let Some(context) = restore {
            if !matches!(outcome, Outcome::Restore | Outcome::RestoreCopy) {
                return Err(PlanError::NotRecoverable);
            }
            if row.size_bytes == 0 {
                return Err(PlanError::InvalidSize);
            }
            restore_bytes = restore_bytes
                .checked_add(row.size_bytes)
                .ok_or(PlanError::UsageOverflow)?;
            Some(
                row.original_folder
                    .destination(mailbox.mailbox_id, context.inbox)?,
            )
        } else {
            None
        };
        steps.push(Step {
            message_id: row.message_id,
            expires_at,
            hold,
            outcome,
            destination,
        });
    }

    if let Some(context) = restore {
        // Apply the same admission thresholds as a mailbox move, including
        // copies whose originals must remain in Recoverable Items.
        let disposition = context
            .quotas
            .evaluate(Store::Primary, context.primary_used_bytes, restore_bytes)
            .map_err(|_| PlanError::UsageOverflow)?;
        if matches!(disposition, Disposition::DenySend | Disposition::DenyAll) {
            return Err(PlanError::QuotaExceeded);
        }
    }
    let audit = AuditReceipt {
        event,
        evaluated_at: now,
        items: steps.len(),
        held: steps.iter().filter(|s| s.hold != Hold::None).count(),
        permanent_deletes: steps
            .iter()
            .filter(|s| s.outcome == Outcome::PermanentlyDelete)
            .count(),
        restore_copies: steps
            .iter()
            .filter(|s| s.outcome == Outcome::RestoreCopy)
            .count(),
        inbox_fallbacks: steps
            .iter()
            .filter(|s| matches!(s.destination, Some(Destination::Inbox(_))))
            .count(),
    };
    Ok(Plan {
        mailbox_id: mailbox.mailbox_id,
        steps,
        restore_bytes,
        audit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mailbox_quota::Thresholds;
    use crate::recoverable_items::Folder;
    use Operation::{AdminRestore, Purge, UserRestore};

    const MAILBOX: Mailbox = Mailbox {
        mailbox_id: 11,
        litigation_hold: false,
        retain_deleted_items_for_days: 2,
    };
    const ORIGINAL: WritableFolder = WritableFolder {
        mailbox_id: 11,
        folder_id: 31,
    };
    const ROW: DeletedItem = DeletedItem {
        mailbox_id: 11,
        message_id: 501,
        item: Item {
            folder: Folder::Deletions,
            deleted_at: 100,
        },
        discovery_hold: false,
        size_bytes: 5,
        original_folder: OriginalFolder::Available(ORIGINAL),
    };
    const DEADLINE: i64 = 172_900;

    fn restore() -> RestoreContext {
        let full = Thresholds::new(0, 0, 0).unwrap();
        RestoreContext {
            inbox: Some(WritableFolder {
                folder_id: 32,
                ..ORIGINAL
            }),
            quotas: MailboxQuotas {
                primary: Thresholds::new(15, 20, 25).unwrap(),
                in_place_archive: full,
                recoverable_items: full,
            },
            primary_used_bytes: 10,
        }
    }

    #[test]
    fn purge_preserves_original_clock_until_exact_deadline() -> Result<(), PlanError> {
        let hidden = Item {
            folder: Folder::Purges,
            ..ROW.item
        };
        let before = plan(MAILBOX, Purge, &[ROW], DEADLINE - 1)?;
        assert_eq!(before.steps[0].expires_at, DEADLINE);
        assert_eq!(before.steps[0].outcome, Outcome::Retain(hidden));
        assert_eq!(before.audit.permanent_deletes, 0);
        let row = DeletedItem {
            item: hidden,
            ..ROW
        };
        let due = plan(MAILBOX, Purge, &[row], DEADLINE)?;
        assert_eq!(due.steps[0].outcome, Outcome::PermanentlyDelete);
        assert_eq!(due.audit.permanent_deletes, 1);
        assert_eq!(due.restore_bytes, 0);
        Ok(())
    }

    #[test]
    fn discovery_and_litigation_override_purge_before_and_after_expiry() -> Result<(), PlanError> {
        for (litigation_hold, discovery_hold, hold, folder) in [
            (true, false, Hold::Litigation, Folder::Purges),
            (false, true, Hold::Discovery, Folder::DiscoveryHolds),
            (true, true, Hold::Discovery, Folder::DiscoveryHolds),
        ] {
            let mailbox = Mailbox {
                litigation_hold,
                ..MAILBOX
            };
            let row = DeletedItem {
                discovery_hold,
                ..ROW
            };
            for now in [100, DEADLINE, i64::MAX] {
                let result = plan(mailbox, Purge, &[row], now)?;
                assert_eq!(result.steps[0].hold, hold);
                assert_eq!(
                    result.steps[0].outcome,
                    Outcome::Retain(Item { folder, ..ROW.item })
                );
                assert_eq!(result.audit.held, 1);
                assert_eq!(result.audit.permanent_deletes, 0);
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_windows_for_both_operations() {
        for operation in [Purge, UserRestore(restore())] {
            for days in [-1, 0] {
                let mailbox = Mailbox {
                    retain_deleted_items_for_days: days,
                    ..MAILBOX
                };
                assert_eq!(
                    plan(mailbox, operation, &[ROW], 100),
                    Err(PlanError::InvalidWindow)
                );
            }
            assert_eq!(
                plan(MAILBOX, operation, &[ROW], 99),
                Err(PlanError::InvalidWindow)
            );
            let overflow = DeletedItem {
                item: Item::soft_delete(i64::MAX),
                ..ROW
            };
            assert_eq!(
                plan(MAILBOX, operation, &[overflow], i64::MAX),
                Err(PlanError::InvalidWindow)
            );
        }
    }

    #[test]
    fn only_admin_can_recover_purges_and_only_inside_window() -> Result<(), PlanError> {
        let row = DeletedItem {
            item: Item {
                folder: Folder::Purges,
                ..ROW.item
            },
            ..ROW
        };
        let admin = AdminRestore(restore());
        assert_eq!(
            plan(MAILBOX, UserRestore(restore()), &[row], 100),
            Err(PlanError::NotRecoverable)
        );
        let result = plan(MAILBOX, admin, &[row], DEADLINE - 1)?;
        assert_eq!(result.steps[0].outcome, Outcome::Restore);
        assert_eq!(
            plan(MAILBOX, admin, &[row], DEADLINE),
            Err(PlanError::NotRecoverable)
        );
        for folder in [
            Folder::Versions,
            Folder::DiscoveryHolds,
            Folder::SubstrateHolds,
        ] {
            let private = DeletedItem {
                item: Item { folder, ..ROW.item },
                ..ROW
            };
            assert_eq!(
                plan(MAILBOX, admin, &[private], 100),
                Err(PlanError::NotRecoverable)
            );
        }
        Ok(())
    }

    #[test]
    fn restore_uses_original_then_inbox_and_audits_only_aggregates() -> Result<(), PlanError> {
        let held = DeletedItem {
            message_id: 402,
            discovery_hold: true,
            size_bytes: 4,
            original_folder: OriginalFolder::Deleted,
            ..ROW
        };
        let result = plan(MAILBOX, UserRestore(restore()), &[ROW, held], 100)?;
        assert_eq!(result.restore_bytes, 9);
        assert_eq!(result.steps[0].message_id, 501);
        assert_eq!(result.steps[0].outcome, Outcome::Restore);
        assert_eq!(result.steps[0].destination, Some(Destination::Original(31)));
        assert_eq!(result.steps[1].message_id, 402);
        assert_eq!(result.steps[1].outcome, Outcome::RestoreCopy);
        assert_eq!(result.steps[1].destination, Some(Destination::Inbox(32)));
        assert_eq!(
            result.audit,
            AuditReceipt {
                event: Event::UserRecover,
                evaluated_at: 100,
                items: 2,
                held: 1,
                permanent_deletes: 0,
                restore_copies: 1,
                inbox_fallbacks: 1,
            }
        );
        let other = DeletedItem {
            message_id: 999,
            ..held
        };
        let replay = plan(MAILBOX, UserRestore(restore()), &[ROW, other], 100)?;
        assert_eq!(result.audit, replay.audit);
        Ok(())
    }

    #[test]
    fn fallback_requires_confirmed_deletion_and_same_mailbox_inbox() {
        let deleted = DeletedItem {
            original_folder: OriginalFolder::Deleted,
            ..ROW
        };
        for inbox in [
            None,
            Some(WritableFolder {
                mailbox_id: 12,
                ..ORIGINAL
            }),
            Some(WritableFolder {
                folder_id: 0,
                ..ORIGINAL
            }),
        ] {
            let operation = UserRestore(RestoreContext { inbox, ..restore() });
            assert_eq!(
                plan(MAILBOX, operation, &[deleted], 100),
                Err(PlanError::InvalidDestination)
            );
        }
        for original_folder in [
            OriginalFolder::Unavailable,
            OriginalFolder::Available(WritableFolder {
                mailbox_id: 12,
                ..ORIGINAL
            }),
            OriginalFolder::Available(WritableFolder {
                folder_id: -1,
                ..ORIGINAL
            }),
        ] {
            let row = DeletedItem {
                original_folder,
                ..ROW
            };
            assert_eq!(
                plan(MAILBOX, UserRestore(restore()), &[row], 100),
                Err(PlanError::InvalidDestination)
            );
        }
    }

    #[test]
    fn quota_includes_every_copy_and_checks_both_additions() {
        let operation = UserRestore(restore());
        let second = DeletedItem {
            message_id: 502,
            discovery_hold: true,
            ..ROW
        };
        assert_eq!(
            plan(MAILBOX, operation, &[ROW, second], 100),
            Err(PlanError::QuotaExceeded)
        );
        let hard = DeletedItem {
            size_bytes: 15,
            ..ROW
        };
        assert_eq!(
            plan(MAILBOX, operation, &[hard], 100),
            Err(PlanError::QuotaExceeded)
        );
        let unknown = DeletedItem {
            size_bytes: 0,
            ..ROW
        };
        assert_eq!(
            plan(MAILBOX, operation, &[unknown], 100),
            Err(PlanError::InvalidSize)
        );
        let huge = DeletedItem {
            size_bytes: u64::MAX,
            ..ROW
        };
        assert_eq!(
            plan(MAILBOX, operation, &[huge], 100),
            Err(PlanError::UsageOverflow)
        );
        assert_eq!(
            plan(MAILBOX, operation, &[huge, second], 100),
            Err(PlanError::UsageOverflow)
        );
    }

    #[test]
    fn no_empty_duplicate_foreign_or_truncated_batches() -> Result<(), PlanError> {
        assert_eq!(
            plan(MAILBOX, Purge, &[], 100),
            Err(PlanError::InvalidBatchSize)
        );
        assert_eq!(
            plan(MAILBOX, Purge, &[ROW, ROW], 100),
            Err(PlanError::DuplicateMessage)
        );
        for row in [
            DeletedItem {
                mailbox_id: 12,
                ..ROW
            },
            DeletedItem {
                message_id: 0,
                ..ROW
            },
        ] {
            assert_eq!(
                plan(MAILBOX, Purge, &[ROW, row], DEADLINE),
                Err(PlanError::InvalidScope)
            );
        }
        let mut rows: Vec<_> = (1..=MAX_BATCH_ITEMS)
            .map(|id| DeletedItem {
                message_id: i64::try_from(id).unwrap(),
                ..ROW
            })
            .collect();
        assert_eq!(
            plan(MAILBOX, Purge, &rows, 100)?.steps.len(),
            MAX_BATCH_ITEMS
        );
        rows.push(ROW);
        assert_eq!(
            plan(MAILBOX, Purge, &rows, 100),
            Err(PlanError::InvalidBatchSize)
        );
        Ok(())
    }
}
