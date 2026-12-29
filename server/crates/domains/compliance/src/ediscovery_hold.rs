//! In-memory In-Place Hold and Content Search evidence for one organization.
//! The caller supplies authorized search results and verified approval records.
//! Durable enforcement, authorization and audit commits stay with the caller.
#![forbid(unsafe_code)]

use crate::custodian_bundle::ItemDigest;
use setjoin_contracts::ids::Digest;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HoldScope {
    pub case_id: i64,
    pub custodian_id: i64,
    pub mailbox_id: i64,
    /// None covers the whole mailbox. A search ID identifies a fixed search.
    pub search_id: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HoldBinding {
    pub hold_id: i64,
    pub scope: HoldScope,
    pub placed_at_unix_seconds: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReleaseApproval {
    pub hold_id: i64,
    pub request_id: i64,
    pub approver_id: i64,
    pub approved_at_unix_seconds: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Release {
    pub approvals: [ReleaseApproval; 2],
    pub released_at_unix_seconds: i64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Hold {
    pub binding: HoldBinding,
    pub release: Option<Release>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HoldError {
    InvalidBinding,
    HoldIdInUse,
    UnknownHold,
    AlreadyReleased,
    InvalidApprovals,
    ScopeMismatch,
    EmptyExport,
    InvalidItem,
    ConflictingItem,
    CountOverflow,
}

/// Records are only exposed by shared reference. Released IDs remain reserved.
#[derive(Default)]
pub struct HoldManager {
    holds: BTreeMap<i64, Hold>,
}

impl HoldManager {
    pub fn place(&mut self, binding: HoldBinding) -> Result<(), HoldError> {
        let scope = binding.scope;
        if binding.hold_id <= 0
            || binding.placed_at_unix_seconds < 0
            || scope.case_id <= 0
            || scope.custodian_id <= 0
            || scope.mailbox_id <= 0
            || scope.search_id.is_some_and(|id| id <= 0)
        {
            return Err(HoldError::InvalidBinding);
        }
        let std::collections::btree_map::Entry::Vacant(slot) = self.holds.entry(binding.hold_id)
        else {
            return Err(HoldError::HoldIdInUse);
        };
        slot.insert(Hold {
            binding,
            release: None,
        });
        Ok(())
    }

    pub fn get(&self, hold_id: i64) -> Option<&Hold> {
        self.holds.get(&hold_id)
    }

    /// Includes overlapping cases. Search-specific coverage still requires
    /// checking item membership before making a retention decision.
    pub fn active_for_mailbox(&self, mailbox_id: i64) -> impl Iterator<Item = &Hold> {
        self.unreleased_for_mailbox_at(mailbox_id, i64::MAX)
    }

    /// A release recorded after the decision time cannot clear protection
    /// for that decision, including after a clock rollback.
    pub(crate) fn unreleased_for_mailbox_at(
        &self,
        mailbox_id: i64,
        now: i64,
    ) -> impl Iterator<Item = &Hold> {
        self.holds.values().filter(move |hold| {
            hold.binding.scope.mailbox_id == mailbox_id
                && hold
                    .release
                    .is_none_or(|r| r.released_at_unix_seconds > now)
        })
    }

    /// Both actors must approve the same request for this hold after placement.
    /// Validate all evidence before changing the sole stored record.
    pub fn release(
        &mut self,
        hold_id: i64,
        approvals: &[ReleaseApproval],
        released_at_unix_seconds: i64,
    ) -> Result<(), HoldError> {
        let hold = self.holds.get_mut(&hold_id).ok_or(HoldError::UnknownHold)?;
        if hold.release.is_some() {
            return Err(HoldError::AlreadyReleased);
        }
        let [first, second] = approvals else {
            return Err(HoldError::InvalidApprovals);
        };
        let window = hold.binding.placed_at_unix_seconds..=released_at_unix_seconds;
        if first.approver_id == second.approver_id
            || first.request_id != second.request_id
            || approvals.iter().any(|approval| {
                approval.hold_id != hold_id
                    || approval.request_id <= 0
                    || approval.approver_id <= 0
                    || !window.contains(&approval.approved_at_unix_seconds)
            })
        {
            return Err(HoldError::InvalidApprovals);
        }
        hold.release = Some(Release {
            approvals: [*first, *second],
            released_at_unix_seconds,
        });
        Ok(())
    }

    /// Collapse identical observations by item ID. Distinct items with the
    /// same bytes retain their separate identities and contribute separately.
    pub fn build_manifest(
        &self,
        hold_id: i64,
        observations: &[ExportItem],
    ) -> Result<ExportManifest, HoldError> {
        let hold = self.get(hold_id).ok_or(HoldError::UnknownHold)?;
        if hold.release.is_some() {
            return Err(HoldError::AlreadyReleased);
        }
        if observations.is_empty() {
            return Err(HoldError::EmptyExport);
        }
        let empty_digest = Digest(Sha256::digest(b"").into());
        let mut unique = BTreeMap::new();
        for observation in observations {
            if observation.scope != hold.binding.scope {
                return Err(HoldError::ScopeMismatch);
            }
            let item = observation.content;
            if item.item_id <= 0
                || item.sha256 == Digest([0; 32])
                || (item.byte_count == 0) != (item.sha256 == empty_digest)
            {
                return Err(HoldError::InvalidItem);
            }
            if unique
                .insert(item.item_id, item)
                .is_some_and(|old| old != item)
            {
                return Err(HoldError::ConflictingItem);
            }
        }
        let items: Vec<_> = unique.into_values().collect();
        let duplicate_count = observations
            .len()
            .checked_sub(items.len())
            .ok_or(HoldError::CountOverflow)?;
        let total_bytes = items.iter().try_fold(0_u64, |total, item| {
            total
                .checked_add(item.byte_count)
                .ok_or(HoldError::CountOverflow)
        })?;
        let summary = AuditSummary {
            item_count: items.len(),
            duplicate_count,
            total_bytes,
            manifest_digest: digest(hold.binding, &items)?,
        };
        Ok(ExportManifest {
            binding: hold.binding,
            items,
            summary,
        })
    }
}

/// Scope comes from the collected result. Check even repeated items against it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExportItem {
    pub scope: HoldScope,
    pub content: ItemDigest,
}

pub struct ExportManifest {
    binding: HoldBinding,
    items: Vec<ItemDigest>,
    summary: AuditSummary,
}

/// Suitable for audit logs. Omits identities, search terms and item hashes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditSummary {
    pub item_count: usize,
    pub duplicate_count: usize,
    pub total_bytes: u64,
    pub manifest_digest: Digest,
}

impl ExportManifest {
    pub fn binding(&self) -> HoldBinding {
        self.binding
    }

    pub fn items(&self) -> &[ItemDigest] {
        &self.items
    }

    pub fn manifest_digest(&self) -> Digest {
        self.summary.manifest_digest
    }

    pub fn audit_summary(&self) -> AuditSummary {
        self.summary
    }
}

/// V1 hashes the tag, hold, case, custodian, mailbox, search (zero for all),
/// placement time and unique count. Each ascending item contributes its ID,
/// byte count and raw SHA-256. All integers are 64-bit big-endian.
fn digest(binding: HoldBinding, items: &[ItemDigest]) -> Result<Digest, HoldError> {
    let mut hash = Sha256::new();
    hash.update(b"setjoin/ediscovery-hold/v1\0");
    let scope = binding.scope;
    for value in [
        binding.hold_id,
        scope.case_id,
        scope.custodian_id,
        scope.mailbox_id,
        scope.search_id.unwrap_or(0),
        binding.placed_at_unix_seconds,
    ] {
        hash.update(value.to_be_bytes());
    }
    let count = u64::try_from(items.len()).map_err(|_| HoldError::CountOverflow)?;
    hash.update(count.to_be_bytes());
    for item in items {
        hash.update(item.item_id.to_be_bytes());
        hash.update(item.byte_count.to_be_bytes());
        hash.update(item.sha256.0);
    }
    Ok(Digest(hash.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: HoldScope = HoldScope {
        case_id: 22,
        custodian_id: 33,
        mailbox_id: 44,
        search_id: Some(55),
    };
    const BINDING: HoldBinding = HoldBinding {
        hold_id: 11,
        scope: SCOPE,
        placed_at_unix_seconds: 100,
    };
    const FIRST: ReleaseApproval = ReleaseApproval {
        hold_id: 11,
        request_id: 66,
        approver_id: 77,
        approved_at_unix_seconds: 101,
    };
    const SECOND: ReleaseApproval = ReleaseApproval {
        approver_id: 88,
        approved_at_unix_seconds: 102,
        ..FIRST
    };

    fn manager() -> HoldManager {
        let mut manager = HoldManager::default();
        manager.place(BINDING).unwrap();
        manager
    }

    fn item(id: i64, bytes: &[u8]) -> ExportItem {
        ExportItem {
            scope: SCOPE,
            content: ItemDigest::from_bytes(id, bytes),
        }
    }

    #[test]
    fn invalid_bindings_never_reserve_an_id() {
        let mut manager = HoldManager::default();
        for scope in [
            HoldScope {
                case_id: 0,
                ..SCOPE
            },
            HoldScope {
                custodian_id: -1,
                ..SCOPE
            },
            HoldScope {
                mailbox_id: 0,
                ..SCOPE
            },
            HoldScope {
                search_id: Some(0),
                ..SCOPE
            },
        ] {
            assert_eq!(
                manager.place(HoldBinding { scope, ..BINDING }),
                Err(HoldError::InvalidBinding)
            );
        }
        for binding in [
            HoldBinding {
                hold_id: 0,
                ..BINDING
            },
            HoldBinding {
                placed_at_unix_seconds: -1,
                ..BINDING
            },
        ] {
            assert_eq!(manager.place(binding), Err(HoldError::InvalidBinding));
        }
        manager.place(BINDING).unwrap();
    }

    #[test]
    fn failed_releases_preserve_the_original_active_binding() {
        let mut manager = manager();
        let invalid = Err(HoldError::InvalidApprovals);
        assert_eq!(manager.release(11, &[], 103), invalid);
        assert_eq!(manager.release(11, &[FIRST], 103), invalid);
        assert_eq!(manager.release(11, &[FIRST, SECOND, FIRST], 103), invalid);
        for second in [
            FIRST,
            ReleaseApproval {
                approver_id: 0,
                ..SECOND
            },
            ReleaseApproval {
                hold_id: 12,
                ..SECOND
            },
            ReleaseApproval {
                request_id: 67,
                ..SECOND
            },
            ReleaseApproval {
                approved_at_unix_seconds: 99,
                ..SECOND
            },
            ReleaseApproval {
                approved_at_unix_seconds: 104,
                ..SECOND
            },
        ] {
            assert_eq!(manager.release(11, &[FIRST, second], 103), invalid);
        }
        assert_eq!(
            manager.release(12, &[FIRST, SECOND], 103),
            Err(HoldError::UnknownHold)
        );
        let hold = manager.get(11).unwrap();
        assert_eq!(hold.binding, BINDING);
        assert_eq!(hold.release, None);
        assert_eq!(manager.active_for_mailbox(44).count(), 1);
    }

    #[test]
    fn release_preserves_evidence_and_does_not_end_overlapping_holds() {
        let mut manager = manager();
        let other_case = HoldScope {
            case_id: 23,
            search_id: None,
            ..SCOPE
        };
        let rebound = HoldBinding {
            scope: other_case,
            ..BINDING
        };
        assert_eq!(manager.place(rebound), Err(HoldError::HoldIdInUse));
        manager
            .place(HoldBinding {
                hold_id: 12,
                ..rebound
            })
            .unwrap();
        assert_eq!(manager.active_for_mailbox(44).count(), 2);
        assert_eq!(manager.active_for_mailbox(45).count(), 0);

        let approvals = [FIRST, SECOND];
        manager.release(11, &approvals, 103).unwrap();
        assert_eq!(
            manager.release(11, &approvals, 104),
            Err(HoldError::AlreadyReleased)
        );
        assert_eq!(manager.place(rebound), Err(HoldError::HoldIdInUse));
        let hold = manager.get(11).unwrap();
        assert_eq!(hold.binding, BINDING);
        assert_eq!(
            hold.release,
            Some(Release {
                approvals,
                released_at_unix_seconds: 103
            })
        );
        assert_eq!(
            manager
                .active_for_mailbox(44)
                .map(|h| h.binding.hold_id)
                .collect::<Vec<_>>(),
            vec![12]
        );
        let row = item(2, b"abc");
        assert_eq!(
            manager.build_manifest(11, &[row]).err(),
            Some(HoldError::AlreadyReleased)
        );
        assert_eq!(
            manager.build_manifest(13, &[row]).err(),
            Some(HoldError::UnknownHold)
        );
    }

    #[test]
    fn canonical_digest_and_audit_counts_ignore_input_order() {
        let manager = manager();
        let a = item(2, b"abc");
        let b = item(10, b"");
        let manifest = manager.build_manifest(11, &[b, a, a, b]).unwrap();
        let sorted = manager.build_manifest(11, &[a, b]).unwrap();
        assert_eq!(manifest.binding(), BINDING);
        assert_eq!(manifest.items(), &[a.content, b.content]);
        assert_eq!(manifest.manifest_digest(), sorted.manifest_digest());
        let pin =
            Digest::from_hex("22b4c5c15fc0a831692e8938edd77b6dcdd545a50f32abe7a731e87c59fdebbb")
                .unwrap();
        assert_eq!(
            manifest.audit_summary(),
            AuditSummary {
                item_count: 2,
                duplicate_count: 2,
                total_bytes: 3,
                manifest_digest: pin,
            }
        );
        assert_eq!(sorted.audit_summary().duplicate_count, 0);
    }

    #[test]
    fn scope_is_checked_before_deduplication_and_bound_to_the_digest() {
        let mut manager = manager();
        let a = item(2, b"abc");
        let original = manager.build_manifest(11, &[a]).unwrap().manifest_digest();
        for scope in [
            HoldScope {
                case_id: 23,
                ..SCOPE
            },
            HoldScope {
                custodian_id: 34,
                ..SCOPE
            },
            HoldScope {
                mailbox_id: 45,
                ..SCOPE
            },
            HoldScope {
                search_id: Some(56),
                ..SCOPE
            },
            HoldScope {
                search_id: None,
                ..SCOPE
            },
        ] {
            let foreign = ExportItem { scope, ..a };
            assert_eq!(
                manager.build_manifest(11, &[a, foreign]).err(),
                Some(HoldError::ScopeMismatch)
            );
            assert_ne!(
                digest(HoldBinding { scope, ..BINDING }, &[a.content]).unwrap(),
                original
            );
        }
        manager
            .place(HoldBinding {
                hold_id: 12,
                ..BINDING
            })
            .unwrap();
        assert_ne!(
            manager.build_manifest(12, &[a]).unwrap().manifest_digest(),
            original
        );
        assert_ne!(
            manager
                .build_manifest(11, &[item(2, b"abd")])
                .unwrap()
                .manifest_digest(),
            original
        );
    }

    #[test]
    fn conflicting_observations_fail_but_distinct_copies_survive() {
        let manager = manager();
        let a = item(2, b"abc");
        let copy = item(3, b"abc");
        let manifest = manager.build_manifest(11, &[a, copy]).unwrap();
        assert_eq!(manifest.items(), &[a.content, copy.content]);
        assert_eq!(manifest.audit_summary().total_bytes, 6);
        let mut resized = a;
        resized.content.byte_count = 4;
        for conflict in [item(2, b"def"), resized] {
            for pair in [[a, conflict], [conflict, a]] {
                assert_eq!(
                    manager.build_manifest(11, &pair).err(),
                    Some(HoldError::ConflictingItem)
                );
            }
        }
    }

    #[test]
    fn malformed_evidence_and_overflow_fail_the_whole_manifest() {
        let manager = manager();
        assert_eq!(
            manager.build_manifest(11, &[]).err(),
            Some(HoldError::EmptyExport)
        );
        let a = item(2, b"abc");
        let mut missing = a;
        missing.content.sha256 = Digest([0; 32]);
        let mut wrong_size = a;
        wrong_size.content.byte_count = 0;
        for bad in [item(0, b"abc"), missing, wrong_size] {
            assert_eq!(
                manager.build_manifest(11, &[a, bad]).err(),
                Some(HoldError::InvalidItem)
            );
        }
        let mut huge = item(i64::MAX, b"x");
        huge.content.byte_count = u64::MAX;
        assert_eq!(
            manager.build_manifest(11, &[a, huge]).err(),
            Some(HoldError::CountOverflow)
        );
        assert_eq!(
            manager
                .build_manifest(11, &[huge, huge])
                .unwrap()
                .audit_summary()
                .total_bytes,
            u64::MAX
        );
    }
}
