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

/// Legacy effective hold. Use Discovery for a matching discovery hold even if
/// the mailbox is also under litigation hold. Use [`Protections`] to report both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    None,
    Litigation,
    Discovery,
}

/// Independent, live protections for this item. In-Place includes matching
/// eDiscovery holds. A clear flag never cancels another source of protection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Protections {
    pub legal_hold: bool,
    pub in_place_hold: bool,
    pub litigation_hold: bool,
    pub immutable_version: bool,
}

impl Protections {
    fn active(self) -> bool {
        self.legal_hold || self.in_place_hold || self.litigation_hold || self.immutable_version
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub single_item_recovery: bool,
    pub retention_seconds: u64,
    pub hold: Hold,
}

impl Policy {
    fn effective(self, mut live: Protections) -> Protections {
        live.in_place_hold |= self.hold == Hold::Discovery;
        live.litigation_hold |= self.hold == Hold::Litigation;
        live
    }

    /// Copy the pre-edit contents here before committing a modification.
    /// If the required copy cannot be stored, the edit must not proceed.
    #[must_use = "Preserve the required version before applying the edit"]
    pub fn version_before_modify(self, live: Protections, now: i64) -> Option<Item> {
        self.effective(live).active().then_some(Item {
            folder: Folder::Versions,
            deleted_at: now,
        })
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgeDenial {
    /// Report every active reason, independently of the destination folder.
    Protected(Protections),
    SingleItemRecovery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeDenied {
    pub retained: Item,
    pub reason: PurgeDenial,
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

    /// Compatibility projection for callers with only the legacy hold.
    pub fn transition(self, event: Event, policy: Policy, now: i64) -> Outcome {
        match self.transition_with_protections(event, policy, Protections::default(), now) {
            Ok(outcome) => outcome,
            Err(denied) => Outcome::Retain(denied.retained),
        }
    }

    /// A denied purge still requires preservation at the returned location.
    /// An early sweep makes no purge attempt.
    pub fn transition_with_protections(
        self,
        event: Event,
        policy: Policy,
        live: Protections,
        now: i64,
    ) -> Result<Outcome, PurgeDenied> {
        let protections = policy.effective(live);
        let expired = self.expired(now, policy.retention_seconds);
        match event {
            Event::UserRecover | Event::AdminRecover => {
                let accessible = self.folder == Folder::Deletions
                    || (event == Event::AdminRecover && self.folder == Folder::Purges);
                if !accessible || expired {
                    return Ok(Outcome::Retain(self));
                }
                return Ok(if protections.active() {
                    Outcome::RestoreCopy
                } else {
                    Outcome::Restore
                });
            }
            Event::Sweep if !expired => return Ok(Outcome::Retain(self)),
            Event::Sweep | Event::Purge => {}
        }

        // Routing priority never determines whether destruction is allowed.
        let (folder, reason) = if protections.active() {
            let folder = match self.folder {
                Folder::Versions | Folder::SubstrateHolds => self.folder,
                _ if protections.in_place_hold => Folder::DiscoveryHolds,
                _ => Folder::Purges,
            };
            (folder, PurgeDenial::Protected(protections))
        } else if policy.single_item_recovery && !expired {
            let folder = match self.folder {
                Folder::Deletions => Folder::Purges,
                hidden => hidden,
            };
            (folder, PurgeDenial::SingleItemRecovery)
        } else {
            return Ok(Outcome::PermanentlyDelete);
        };
        Err(PurgeDenied {
            retained: Self { folder, ..self },
            reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Event::{AdminRecover, Purge, Sweep, UserRecover};
    use super::Folder::{Deletions, DiscoveryHolds, Purges, SubstrateHolds, Versions};
    use super::Outcome::{PermanentlyDelete, Restore, RestoreCopy, Retain};
    use super::{
        Hold, Item, Policy, Protections, PurgeDenial, PurgeDenied, Quota, QuotaError, QuotaStatus,
        Usage,
    };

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
        assert_eq!(
            item.transition_with_protections(Purge, POLICY, Protections::default(), 105),
            Err(PurgeDenied {
                retained: hidden,
                reason: PurgeDenial::SingleItemRecovery,
            })
        );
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
                let destination = if matches!(folder, Versions | SubstrateHolds) {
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
    fn every_protection_combination_blocks_until_the_last_release() {
        let clear = Protections::default();
        assert_eq!(POLICY.version_before_modify(clear, 100), None);
        for mask in 1..16 {
            let live = Protections {
                legal_hold: mask & 1 != 0,
                in_place_hold: mask & 2 != 0,
                litigation_hold: mask & 4 != 0,
                immutable_version: mask & 8 != 0,
            };
            assert_eq!(
                POLICY.version_before_modify(live, 100),
                Some(Item {
                    folder: Versions,
                    deleted_at: 100,
                })
            );
            assert_eq!(
                Item::soft_delete(100).transition_with_protections(UserRecover, POLICY, live, 101),
                Ok(RestoreCopy)
            );
            for folder in [Deletions, Versions, Purges, DiscoveryHolds, SubstrateHolds] {
                let item = Item {
                    folder,
                    deleted_at: 100,
                };
                let target = match folder {
                    Versions | SubstrateHolds => folder,
                    _ if live.in_place_hold => DiscoveryHolds,
                    _ => Purges,
                };
                let retained = Item {
                    folder: target,
                    ..item
                };
                for single_item_recovery in [false, true] {
                    let policy = Policy {
                        single_item_recovery,
                        ..POLICY
                    };
                    for (event, now) in [(Purge, 109), (Purge, 110), (Sweep, 110)] {
                        assert_eq!(
                            item.transition_with_protections(event, policy, live, now),
                            Err(PurgeDenied {
                                retained,
                                reason: PurgeDenial::Protected(live),
                            }),
                            "{event:?} at {now} in {folder:?} under {live:?}"
                        );
                    }
                    for event in [Purge, Sweep] {
                        assert_eq!(
                            retained.transition_with_protections(event, policy, clear, 111),
                            Ok(PermanentlyDelete)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn live_flags_cannot_clear_policy_holds_or_displace_prior_versions() {
        let policy = Policy {
            hold: Hold::Litigation,
            ..POLICY
        };
        let discovery = Protections {
            in_place_hold: true,
            ..Protections::default()
        };
        for deleted_at in [100, 105] {
            let version = Item {
                folder: Versions,
                deleted_at,
            };
            assert_eq!(
                policy.version_before_modify(Protections::default(), deleted_at),
                Some(version)
            );
            assert_eq!(
                version.transition_with_protections(Purge, policy, discovery, 120),
                Err(PurgeDenied {
                    retained: version,
                    reason: PurgeDenial::Protected(Protections {
                        litigation_hold: true,
                        ..discovery
                    }),
                })
            );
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
