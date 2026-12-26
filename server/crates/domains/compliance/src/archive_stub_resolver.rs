//! Verify a proposed or stored in-place archive pointer against a trusted
//! primary record and an independent read of the durable archive copy.
//! Only the summary and fieldless errors are suitable for diagnostics.
//!
//! This integrity check grants no permission to move or delete mail. The
//! caller must enforce governance decisions and recheck the same snapshot
//! atomically with any replacement of primary content.
#![forbid(unsafe_code)]

use crate::custodian_bundle::ItemDigest;
use crate::ediscovery_export_manifest::MAX_ITEM_BYTES;
use crate::ediscovery_hold::{HoldBinding, HoldManager};
use crate::exchange_governance_engine::Protection;
use crate::mrm_retention_tags::Holds;
use setjoin_contracts::ids::Digest;

/// Bound the mailbox's active holds, search matches and archive bindings.
pub const MAX_HOLDS_PER_ITEM: usize = 256;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Mailbox {
    pub tenant_id: i64,
    /// Logical owner, including for copies on auxiliary shards.
    pub mailbox_id: i64,
}

#[derive(Clone, Copy)]
pub struct ArchiveHolds<'a> {
    pub flags: Holds,
    /// Already enforced on the archive item, in ascending hold ID order.
    pub bindings: &'a [HoldBinding],
}

/// Authenticated mailbox and independent pin of the original item. Never
/// derive these from the stub or the archive lookup result.
#[derive(Clone, Copy)]
pub struct PrimaryItem<'a> {
    pub owner: Mailbox,
    pub content: ItemDigest,
    /// None means unknown or partial, even if no hold flags were observed.
    pub protection: Option<Protection<'a>>,
}

#[derive(Clone, Copy)]
pub struct ArchiveStub {
    pub owner: Mailbox,
    pub primary_item_id: i64,
    pub shard_id: u64,
    pub target: ItemDigest,
}

#[derive(Clone, Copy)]
pub struct ArchiveItem<'a> {
    /// Reconstruct from the archive's owner, source backlink, storage
    /// location and recorded content metadata, independently of the stub.
    pub binding: ArchiveStub,
    /// None means a missing object. An empty object still has a SHA-256.
    pub bytes: Option<&'a [u8]>,
    /// Protections already effective on this copy, never a planned transfer.
    pub holds: Option<ArchiveHolds<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StubError {
    InvalidIdentity,
    OwnerMismatch,
    PointerMismatch,
    OrphanStub,
    AmbiguousTarget,
    SizeLimit,
    ContentMismatch,
    InvalidHoldEvidence,
    HoldNotPreserved,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerificationSummary {
    pub verified_bytes: u64,
    pub preserved_bindings: usize,
}

/// Pass all live rows returned by the exact target lookup and the verified
/// tenant's current, bounded hold snapshot. Propagate lookup failures separately.
/// Check ownership before reporting whether a target exists.
pub fn verify_stub(
    registry: &HoldManager,
    primary: PrimaryItem<'_>,
    stub: ArchiveStub,
    targets: &[ArchiveItem<'_>],
) -> Result<VerificationSummary, StubError> {
    if primary.owner.tenant_id <= 0
        || primary.owner.mailbox_id <= 0
        || primary.content.item_id <= 0
        || stub.shard_id == 0
        || stub.target.item_id <= 0
    {
        return Err(StubError::InvalidIdentity);
    }
    if stub.owner != primary.owner {
        return Err(StubError::OwnerMismatch);
    }
    if stub.primary_item_id != primary.content.item_id {
        return Err(StubError::PointerMismatch);
    }
    let item = match targets {
        [] => return Err(StubError::OrphanStub),
        [item] => item,
        _ => return Err(StubError::AmbiguousTarget),
    };
    let actual = item.binding;
    if actual.owner != primary.owner {
        return Err(StubError::OwnerMismatch);
    }
    if actual.primary_item_id != primary.content.item_id
        || actual.shard_id != stub.shard_id
        || actual.target.item_id != stub.target.item_id
    {
        return Err(StubError::PointerMismatch);
    }

    let bytes = item.bytes.ok_or(StubError::OrphanStub)?;
    let length = u64::try_from(bytes.len()).map_err(|_| StubError::SizeLimit)?;
    if length > MAX_ITEM_BYTES || primary.content.byte_count > MAX_ITEM_BYTES {
        return Err(StubError::SizeLimit);
    }
    if length != primary.content.byte_count
        || primary.content.sha256 == Digest([0; 32])
        || stub.target.sha256 != primary.content.sha256
        || stub.target.byte_count != length
        || actual.target != stub.target
    {
        return Err(StubError::ContentMismatch);
    }
    let preserved_bindings = verify_holds(registry, primary, item)?;
    if ItemDigest::from_bytes(actual.target.item_id, bytes) != actual.target {
        return Err(StubError::ContentMismatch);
    }
    Ok(VerificationSummary {
        verified_bytes: length,
        preserved_bindings,
    })
}

fn verify_holds(
    registry: &HoldManager,
    primary: PrimaryItem<'_>,
    item: &ArchiveItem<'_>,
) -> Result<usize, StubError> {
    let required = primary.protection.ok_or(StubError::InvalidHoldEvidence)?;
    let archived = item.holds.ok_or(StubError::InvalidHoldEvidence)?;
    let searches = required
        .matched_search_ids
        .ok_or(StubError::InvalidHoldEvidence)?;
    if archived.bindings.len() > MAX_HOLDS_PER_ITEM
        || searches.len() > MAX_HOLDS_PER_ITEM
        || searches.iter().any(|id| *id <= 0)
    {
        return Err(StubError::InvalidHoldEvidence);
    }
    if (required.holds.litigation && !archived.flags.litigation)
        || (required.holds.in_place && !archived.flags.in_place)
        || (required.holds.retention_lock && !archived.flags.retention_lock)
    {
        return Err(StubError::HoldNotPreserved);
    }
    let mailbox_id = primary.owner.mailbox_id;
    let mut previous = 0;
    for binding in archived.bindings {
        if binding.hold_id <= previous
            || binding.scope.mailbox_id != mailbox_id
            || !registry
                .get(binding.hold_id)
                .is_some_and(|hold| hold.release.is_none() && hold.binding == *binding)
        {
            return Err(StubError::InvalidHoldEvidence);
        }
        previous = binding.hold_id;
    }
    // Derive coverage independently so omitting a case from the archive
    // cannot make an item appear unprotected.
    for (index, hold) in registry.active_for_mailbox(mailbox_id).enumerate() {
        if index >= MAX_HOLDS_PER_ITEM {
            return Err(StubError::InvalidHoldEvidence);
        }
        let binding = hold.binding;
        if binding
            .scope
            .search_id
            .is_none_or(|id| searches.contains(&id))
            && archived
                .bindings
                .binary_search_by_key(&binding.hold_id, |other| other.hold_id)
                .is_err()
        {
            return Err(StubError::HoldNotPreserved);
        }
    }
    Ok(archived.bindings.len())
}

#[cfg(test)]
mod tests {
    use super::StubError::*;
    use super::*;
    use crate::ediscovery_hold::{HoldError, HoldScope, ReleaseApproval};

    const OWNER: Mailbox = Mailbox {
        tenant_id: 321,
        mailbox_id: 654,
    };
    const CLEAR: Holds = Holds {
        litigation: false,
        in_place: false,
        retention_lock: false,
    };
    const PROTECTION: Protection<'static> = Protection {
        holds: CLEAR,
        matched_search_ids: Some(&[]),
    };
    const ARCHIVED: ArchiveHolds<'static> = ArchiveHolds {
        flags: CLEAR,
        bindings: &[],
    };
    const MAILBOX_HOLD: HoldBinding = HoldBinding {
        hold_id: 11,
        scope: HoldScope {
            case_id: 41,
            custodian_id: 42,
            mailbox_id: OWNER.mailbox_id,
            search_id: None,
        },
        placed_at_unix_seconds: 100,
    };
    const SEARCH_HOLD: HoldBinding = HoldBinding {
        hold_id: 12,
        scope: HoldScope {
            case_id: 43,
            search_id: Some(7),
            ..MAILBOX_HOLD.scope
        },
        ..MAILBOX_HOLD
    };

    fn sample(bytes: &[u8]) -> (PrimaryItem<'_>, ArchiveStub, ArchiveItem<'_>) {
        let primary = PrimaryItem {
            owner: OWNER,
            content: ItemDigest::from_bytes(1234, bytes),
            protection: Some(PROTECTION),
        };
        let stub = ArchiveStub {
            owner: OWNER,
            primary_item_id: primary.content.item_id,
            shard_id: 2,
            target: ItemDigest::from_bytes(5678, bytes),
        };
        let item = ArchiveItem {
            binding: stub,
            bytes: Some(bytes),
            holds: Some(ARCHIVED),
        };
        (primary, stub, item)
    }

    #[test]
    fn exact_bytes_and_diagnostics_exclude_identifiers_and_digests() {
        let registry = HoldManager::default();
        let (primary, stub, mut item) = sample(b"abc");
        let result = verify_stub(&registry, primary, stub, &[item]);
        assert_eq!(
            format!("{result:?}"),
            "Ok(VerificationSummary { verified_bytes: 3, preserved_bindings: 0 })"
        );
        item.bytes = Some(b"abd");
        let mismatch = verify_stub(&registry, primary, stub, &[item]);
        assert_eq!(mismatch, Err(ContentMismatch));
        assert_eq!(format!("{mismatch:?}"), "Err(ContentMismatch)");
    }

    #[test]
    fn distinguishes_orphans_ambiguous_rows_and_empty_content() {
        let registry = HoldManager::default();
        let (primary, stub, mut item) = sample(b"");
        let verify = |rows: &[ArchiveItem<'_>]| verify_stub(&registry, primary, stub, rows);
        assert!(verify(&[item]).is_ok());
        assert_eq!(verify(&[]), Err(OrphanStub));
        assert_eq!(verify(&[item, item]), Err(AmbiguousTarget));
        item.bytes = None;
        assert_eq!(verify(&[item]), Err(OrphanStub));
    }

    #[test]
    fn authenticates_both_owners_even_when_they_agree() {
        let registry = HoldManager::default();
        let (primary, stub, mut item) = sample(b"abc");
        for owner in [
            Mailbox {
                tenant_id: 1,
                ..OWNER
            },
            Mailbox {
                mailbox_id: 1,
                ..OWNER
            },
        ] {
            let foreign = ArchiveStub { owner, ..stub };
            item.binding = foreign;
            assert_eq!(
                verify_stub(&registry, primary, foreign, &[]),
                Err(OwnerMismatch)
            );
            for pointer in [stub, foreign] {
                assert_eq!(
                    verify_stub(&registry, primary, pointer, &[item]),
                    Err(OwnerMismatch)
                );
            }
        }
    }

    #[test]
    fn rejects_invalid_keys_and_same_content_substitution() {
        let registry = HoldManager::default();
        let (mut primary, stub, mut item) = sample(b"abc");
        for other in [
            ArchiveStub {
                primary_item_id: 23,
                ..stub
            },
            ArchiveStub {
                shard_id: 1,
                ..stub
            },
            ArchiveStub {
                target: ItemDigest::from_bytes(99, b"abc"),
                ..stub
            },
        ] {
            item.binding = other;
            assert_eq!(
                verify_stub(&registry, primary, stub, &[item]),
                Err(PointerMismatch)
            );
        }
        let mut invalid = stub;
        invalid.target.item_id = 0;
        for pointer in [
            invalid,
            ArchiveStub {
                shard_id: 0,
                ..stub
            },
        ] {
            assert_eq!(
                verify_stub(&registry, primary, pointer, &[]),
                Err(InvalidIdentity)
            );
        }
        primary.owner.tenant_id = -1;
        assert_eq!(
            verify_stub(&registry, primary, stub, &[]),
            Err(InvalidIdentity)
        );
    }

    #[test]
    fn metadata_agreement_does_not_replace_the_primary_pin_or_object_read() {
        let registry = HoldManager::default();
        let (mut primary, stub, mut item) = sample(b"abc");
        let (_, other, replaced) = sample(b"xyz");
        assert_eq!(
            verify_stub(&registry, primary, other, &[replaced]),
            Err(ContentMismatch)
        );
        item.binding.target.sha256 = Digest([0; 32]);
        assert_eq!(
            verify_stub(&registry, primary, stub, &[item]),
            Err(ContentMismatch)
        );
        item.binding = stub;
        item.binding.target.byte_count = 4;
        assert_eq!(
            verify_stub(&registry, primary, stub, &[item]),
            Err(ContentMismatch)
        );
        item.binding = stub;
        item.bytes = Some(b"ab");
        assert_eq!(
            verify_stub(&registry, primary, stub, &[item]),
            Err(ContentMismatch)
        );
        primary.content.byte_count = u64::MAX;
        assert_eq!(
            verify_stub(&registry, primary, stub, &[item]),
            Err(SizeLimit)
        );
    }

    #[test]
    fn every_item_protection_must_already_be_effective() {
        let registry = HoldManager::default();
        let (mut primary, stub, mut item) = sample(b"abc");
        for holds in [
            Holds {
                litigation: true,
                ..CLEAR
            },
            Holds {
                in_place: true,
                ..CLEAR
            },
            Holds {
                retention_lock: true,
                ..CLEAR
            },
        ] {
            primary.protection = Some(Protection {
                holds,
                ..PROTECTION
            });
            item.holds = Some(ARCHIVED);
            assert_eq!(
                verify_stub(&registry, primary, stub, &[item]),
                Err(HoldNotPreserved)
            );
            item.holds = Some(ArchiveHolds {
                flags: holds,
                ..ARCHIVED
            });
            assert!(verify_stub(&registry, primary, stub, &[item]).is_ok());
        }
    }

    #[test]
    fn overlapping_cases_require_each_applicable_live_binding() -> Result<(), HoldError> {
        let mut registry = HoldManager::default();
        registry.place(MAILBOX_HOLD)?;
        registry.place(SEARCH_HOLD)?;
        let (mut primary, stub, mut item) = sample(b"abc");
        assert_eq!(
            verify_stub(&registry, primary, stub, &[item]),
            Err(HoldNotPreserved)
        );
        item.holds = Some(ArchiveHolds {
            bindings: &[MAILBOX_HOLD],
            ..ARCHIVED
        });
        assert!(verify_stub(&registry, primary, stub, &[item]).is_ok());
        primary.protection = Some(Protection {
            matched_search_ids: Some(&[7]),
            ..PROTECTION
        });
        assert_eq!(
            verify_stub(&registry, primary, stub, &[item]),
            Err(HoldNotPreserved)
        );
        item.holds = Some(ArchiveHolds {
            bindings: &[MAILBOX_HOLD, SEARCH_HOLD],
            ..ARCHIVED
        });
        assert_eq!(
            verify_stub(&registry, primary, stub, &[item]),
            Ok(VerificationSummary {
                verified_bytes: 3,
                preserved_bindings: 2
            })
        );

        let approval = |approver_id| ReleaseApproval {
            hold_id: SEARCH_HOLD.hold_id,
            request_id: 27,
            approver_id,
            approved_at_unix_seconds: 101,
        };
        registry.release(SEARCH_HOLD.hold_id, &[approval(1), approval(2)], 102)?;
        assert_eq!(
            verify_stub(&registry, primary, stub, &[item]),
            Err(InvalidHoldEvidence)
        );
        item.holds = Some(ARCHIVED);
        assert_eq!(
            verify_stub(&registry, primary, stub, &[item]),
            Err(HoldNotPreserved)
        );
        Ok(())
    }

    #[test]
    fn hold_limits_are_inclusive_and_never_truncate_a_snapshot() -> Result<(), HoldError> {
        let mut registry = HoldManager::default();
        let (mut primary, stub, mut item) = sample(b"abc");
        let mut bindings = [MAILBOX_HOLD; MAX_HOLDS_PER_ITEM];
        for (id, binding) in (1_i64..).zip(&mut bindings) {
            binding.hold_id = id;
            registry.place(*binding)?;
        }
        item.holds = Some(ArchiveHolds {
            bindings: &bindings,
            ..ARCHIVED
        });
        assert!(verify_stub(&registry, primary, stub, &[item]).is_ok());
        primary.protection = Some(Protection {
            matched_search_ids: Some(&[7; MAX_HOLDS_PER_ITEM + 1]),
            ..PROTECTION
        });
        assert_eq!(
            verify_stub(&registry, primary, stub, &[item]),
            Err(InvalidHoldEvidence)
        );
        primary.protection = Some(PROTECTION);
        registry.place(HoldBinding {
            hold_id: i64::MAX,
            ..SEARCH_HOLD
        })?;
        assert_eq!(
            verify_stub(&registry, primary, stub, &[item]),
            Err(InvalidHoldEvidence)
        );
        Ok(())
    }

    #[test]
    fn incomplete_unknown_or_noncanonical_hold_evidence_fails_closed() -> Result<(), HoldError> {
        let mut registry = HoldManager::default();
        registry.place(MAILBOX_HOLD)?;
        let (mut primary, stub, mut item) = sample(b"abc");
        let mut changed = MAILBOX_HOLD;
        changed.scope.case_id = 99;
        let rebound = [changed];
        for bindings in [
            None,
            Some(rebound.as_slice()),
            Some([SEARCH_HOLD].as_slice()),
            Some([MAILBOX_HOLD, MAILBOX_HOLD].as_slice()),
            Some([MAILBOX_HOLD; MAX_HOLDS_PER_ITEM + 1].as_slice()),
        ] {
            item.holds = bindings.map(|bindings| ArchiveHolds {
                bindings,
                ..ARCHIVED
            });
            assert_eq!(
                verify_stub(&registry, primary, stub, &[item]),
                Err(InvalidHoldEvidence)
            );
        }
        item.holds = Some(ArchiveHolds {
            bindings: &[MAILBOX_HOLD],
            ..ARCHIVED
        });
        for protection in [
            None,
            Some(Protection {
                matched_search_ids: None,
                ..PROTECTION
            }),
            Some(Protection {
                matched_search_ids: Some(&[0]),
                ..PROTECTION
            }),
        ] {
            primary.protection = protection;
            assert_eq!(
                verify_stub(&registry, primary, stub, &[item]),
                Err(InvalidHoldEvidence)
            );
        }
        Ok(())
    }
}
