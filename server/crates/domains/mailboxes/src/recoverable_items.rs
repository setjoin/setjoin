//! Exchange Recoverable Items projections for one mailbox. The caller supplies
//! live holds, authorization and UTC Unix seconds. Reducers own durable changes.
#![forbid(unsafe_code)]

pub use crate::mailbox_quota::QuotaError;

/// Logical bytes in each folder. An internal move adds no bytes to the store.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub deletions: u64,
    pub versions: u64,
    pub purges: u64,
    pub discovery_holds: u64,
    pub substrate_holds: u64,
}

impl Usage {
    pub fn total_bytes(self) -> Result<u64, QuotaError> {
        [
            self.deletions,
            self.versions,
            self.purges,
            self.discovery_holds,
            self.substrate_holds,
        ]
        .into_iter()
        .try_fold(0_u64, u64::checked_add)
        .ok_or(QuotaError::UsageOverflow)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    warning_bytes: u64,
    quota_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaStatus {
    BelowWarning,
    Warning,
    QuotaReached,
}

impl Quota {
    pub fn new(warning_bytes: u64, quota_bytes: u64) -> Result<Self, QuotaError> {
        if warning_bytes > quota_bytes {
            return Err(QuotaError::InvalidThresholdOrder);
        }
        Ok(Self {
            warning_bytes,
            quota_bytes,
        })
    }

    /// Both thresholds are inclusive. Only new copies consume capacity.
    /// A full store must still permit preservation moves and recovery.
    pub fn evaluate(self, usage: Usage, incoming_bytes: u64) -> Result<QuotaStatus, QuotaError> {
        let projected = usage
            .total_bytes()?
            .checked_add(incoming_bytes)
            .ok_or(QuotaError::UsageOverflow)?;
        Ok(if projected >= self.quota_bytes {
            QuotaStatus::QuotaReached
        } else if projected >= self.warning_bytes {
            QuotaStatus::Warning
        } else {
            QuotaStatus::BelowWarning
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Folder {
    Deletions,
    Versions,
    Purges,
    DiscoveryHolds,
    SubstrateHolds,
}

/// Effective hold for this item. Use Discovery for a matching discovery hold
/// even if the mailbox is also under litigation hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    None,
    Litigation,
    Discovery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub single_item_recovery: bool,
    pub retention_seconds: u64,
    pub hold: Hold,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Item {
    pub folder: Folder,
    /// Original deletion or version capture time, preserved across moves.
    pub deleted_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    UserRecover,
    AdminRecover,
    Purge,
    Sweep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Outcome {
    /// Keep the item at the returned location, moving it if necessary.
    Retain(Item),
    Restore,
    /// Restore a copy while preserving the held original in place.
    RestoreCopy,
    PermanentlyDelete,
}

impl Item {
    pub fn soft_delete(now: i64) -> Self {
        Self {
            folder: Folder::Deletions,
            deleted_at: now,
        }
    }

    /// Expiry is inclusive. A zero-length window expires at deletion, and a
    /// deadline beyond the representable clock range cannot have passed.
    pub fn expired(self, now: i64, retention_seconds: u64) -> bool {
        self.deleted_at
            .checked_add_unsigned(retention_seconds)
            .is_some_and(|deadline| now >= deadline)
    }

    pub fn transition(self, event: Event, policy: Policy, now: i64) -> Outcome {
        let expired = self.expired(now, policy.retention_seconds);
        match event {
            Event::UserRecover | Event::AdminRecover => {
                let accessible = self.folder == Folder::Deletions
                    || (event == Event::AdminRecover && self.folder == Folder::Purges);
                if !accessible || expired {
                    return Outcome::Retain(self);
                }
                return if policy.hold == Hold::None {
                    Outcome::Restore
                } else {
                    Outcome::RestoreCopy
                };
            }
            Event::Sweep if !expired => return Outcome::Retain(self),
            Event::Sweep | Event::Purge => {}
        }

        // Every destructive path resolves the live hold before considering
        // expiry or the single-item recovery switch.
        let folder = match policy.hold {
            Hold::Discovery | Hold::Litigation if self.folder == Folder::SubstrateHolds => {
                Folder::SubstrateHolds
            }
            Hold::Discovery => Folder::DiscoveryHolds,
            Hold::Litigation => Folder::Purges,
            Hold::None if policy.single_item_recovery && !expired => match self.folder {
                Folder::Deletions => Folder::Purges,
                hidden => hidden,
            },
            Hold::None => return Outcome::PermanentlyDelete,
        };
        Outcome::Retain(Self { folder, ..self })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Event::{AdminRecover, Purge, Sweep, UserRecover};
    use Folder::{Deletions, DiscoveryHolds, Purges, SubstrateHolds, Versions};
    use Outcome::{PermanentlyDelete, Restore, RestoreCopy, Retain};

    const POLICY: Policy = Policy {
        single_item_recovery: true,
        retention_seconds: 10,
        hold: Hold::None,
    };

    #[test]
    fn quota_counts_all_folders_and_incoming_bytes_once() -> Result<(), QuotaError> {
        let usage = Usage {
            deletions: 1,
            versions: 2,
            purges: 4,
            discovery_holds: 8,
            substrate_holds: 16,
        };
        assert_eq!(usage.total_bytes(), Ok(31));
        let quota = Quota::new(32, 34)?;
        for (incoming, expected) in [
            (0, QuotaStatus::BelowWarning),
            (1, QuotaStatus::Warning),
            (2, QuotaStatus::Warning),
            (3, QuotaStatus::QuotaReached),
            (4, QuotaStatus::QuotaReached),
        ] {
            assert_eq!(quota.evaluate(usage, incoming), Ok(expected));
        }
        Ok(())
    }

    #[test]
    fn rejects_inverted_limits_and_hard_limit_wins_ties() -> Result<(), QuotaError> {
        assert_eq!(Quota::new(2, 1), Err(QuotaError::InvalidThresholdOrder));
        let quota = Quota::new(0, 0)?;
        assert_eq!(
            quota.evaluate(Usage::default(), 0),
            Ok(QuotaStatus::QuotaReached)
        );
        Ok(())
    }

    #[test]
    fn distinguishes_full_store_from_both_kinds_of_overflow() -> Result<(), QuotaError> {
        let quota = Quota::new(1, u64::MAX)?;
        let full = Usage {
            versions: u64::MAX,
            ..Usage::default()
        };
        let overflow = Usage {
            substrate_holds: 1,
            ..full
        };
        assert_eq!(quota.evaluate(full, 0), Ok(QuotaStatus::QuotaReached));
        assert_eq!(quota.evaluate(full, 1), Err(QuotaError::UsageOverflow));
        assert_eq!(quota.evaluate(overflow, 0), Err(QuotaError::UsageOverflow));
        Ok(())
    }

    #[test]
    fn purge_hides_item_without_restarting_recovery_window() {
        let item = Item::soft_delete(100);
        assert_eq!(item.folder, Deletions);
        assert_eq!(item.transition(UserRecover, POLICY, 101), Restore);
        let hidden = Item {
            folder: Purges,
            ..item
        };
        assert_eq!(item.transition(Purge, POLICY, 105), Retain(hidden));
        assert_eq!(hidden.transition(Purge, POLICY, 109), Retain(hidden));
        assert_eq!(hidden.transition(UserRecover, POLICY, 109), Retain(hidden));
        assert_eq!(hidden.transition(AdminRecover, POLICY, 109), Restore);
        assert_eq!(hidden.transition(AdminRecover, POLICY, 110), Retain(hidden));
        assert_eq!(hidden.transition(Sweep, POLICY, 109), Retain(hidden));
        assert_eq!(hidden.transition(Sweep, POLICY, 110), PermanentlyDelete);
        assert_eq!(item.transition(Purge, POLICY, 110), PermanentlyDelete);
    }

    #[test]
    fn disabling_recovery_allows_explicit_purge_but_does_not_accelerate_sweep() {
        let policy = Policy {
            single_item_recovery: false,
            ..POLICY
        };
        let item = Item::soft_delete(100);
        assert_eq!(item.transition(Sweep, policy, 109), Retain(item));
        assert_eq!(item.transition(Purge, policy, 109), PermanentlyDelete);
        assert_eq!(item.transition(Sweep, policy, 110), PermanentlyDelete);
    }

    #[test]
    fn holds_override_purge_and_expiry_in_every_folder() {
        for folder in [Deletions, Versions, Purges, DiscoveryHolds, SubstrateHolds] {
            let item = Item {
                folder,
                deleted_at: 100,
            };
            for (hold, target) in [
                (Hold::Discovery, DiscoveryHolds),
                (Hold::Litigation, Purges),
            ] {
                let destination = if folder == SubstrateHolds {
                    folder
                } else {
                    target
                };
                let held = Item {
                    folder: destination,
                    ..item
                };
                for single_item_recovery in [false, true] {
                    let policy = Policy {
                        hold,
                        single_item_recovery,
                        ..POLICY
                    };
                    assert_eq!(item.transition(Sweep, policy, 109), Retain(item));
                    for (event, now) in [(Purge, 109), (Purge, 110), (Sweep, 111)] {
                        assert_eq!(item.transition(event, policy, now), Retain(held));
                    }
                    assert_eq!(held.transition(Sweep, policy, 112), Retain(held));
                    assert_eq!(held.transition(Sweep, POLICY, 112), PermanentlyDelete);
                }
            }
        }
    }

    #[test]
    fn recovery_preserves_held_originals_and_excludes_private_folders() {
        let policy = Policy {
            hold: Hold::Discovery,
            ..POLICY
        };
        let item = Item::soft_delete(100);
        assert_eq!(item.transition(UserRecover, policy, 101), RestoreCopy);
        assert_eq!(item.transition(UserRecover, policy, 110), Retain(item));
        for folder in [Versions, DiscoveryHolds, SubstrateHolds] {
            let hidden = Item { folder, ..item };
            assert_eq!(hidden.transition(AdminRecover, policy, 101), Retain(hidden));
            assert_eq!(hidden.transition(Purge, POLICY, 101), Retain(hidden));
        }
    }

    #[test]
    fn expiry_handles_zero_future_dates_and_extreme_timestamps() {
        let item = Item::soft_delete(100);
        assert!(!item.expired(99, 0));
        assert!(item.expired(100, 0));
        assert!(!Item::soft_delete(i64::MAX).expired(i64::MAX, 1));
        let oldest = Item::soft_delete(i64::MIN);
        assert!(!oldest.expired(0, u64::MAX));
        assert!(oldest.expired(i64::MAX, u64::MAX));
    }
}
