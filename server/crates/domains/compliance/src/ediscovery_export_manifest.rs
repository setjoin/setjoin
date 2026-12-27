//! Evidence for an authorized, single-case export. The caller establishes search
//! membership, supplies the collection snapshots and retains the resulting digest
//! independently with the case. A digest supplied by the export cannot prove origin.
//! Only the verification summary and fieldless errors are suitable for logging.
#![forbid(unsafe_code)]

use crate::custodian_bundle::{HoldSnapshot, ItemDigest};
use crate::ediscovery_hold::{HoldBinding, HoldManager};
use setjoin_contracts::ids::Digest;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

/// Match the mail export selection limit.
pub const MAX_ITEMS: usize = 500;
pub const MAX_ITEM_BYTES: u64 = 64 * 1024 * 1024;
/// Inclusive logical byte limit across all sources, including duplicates.
pub const MAX_EXPORT_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy)]
pub struct ExportItem<'a> {
    pub binding: HoldBinding,
    /// Trusted collection policy. All rows for a custodian must agree on its
    /// epoch and indexing limit. The indexing limit does not exclude evidence.
    pub snapshot: HoldSnapshot,
    pub item_id: i64,
    pub bytes: &'a [u8],
}

/// A delivered object and the address under which it was delivered.
#[derive(Clone, Copy)]
pub struct ExportObject<'a> {
    pub sha256: Digest,
    pub bytes: &'a [u8],
}

/// Item IDs are local to a mailbox. The least key for a digest is its primary.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct ItemKey {
    pub custodian_id: i64,
    pub mailbox_id: i64,
    pub item_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ManifestEntry {
    pub binding: HoldBinding,
    pub snapshot: HoldSnapshot,
    pub content: ItemDigest,
}

impl ManifestEntry {
    pub fn key(&self) -> ItemKey {
        ItemKey {
            custodian_id: self.binding.scope.custodian_id,
            mailbox_id: self.binding.scope.mailbox_id,
            item_id: self.content.item_id,
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ExportManifest {
    /// One row per source, including every duplicate, in strictly ascending key order.
    pub entries: Vec<ManifestEntry>,
    /// Direct links only. Primaries have no outgoing link.
    pub duplicates: BTreeMap<ItemKey, ItemKey>,
    pub manifest_digest: Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct VerificationSummary {
    pub custodian_count: usize,
    pub item_count: usize,
    pub primary_count: usize,
    pub duplicate_count: usize,
    pub logical_bytes: u64,
    pub exported_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManifestError {
    InvalidCount,
    SizeLimit,
    HoldMismatch,
    InvalidSnapshot,
    InvalidItem,
    NonCanonicalOrder,
    InvalidMapping,
    DigestMismatch,
    InventoryMismatch,
    ContentMismatch,
}

impl ExportManifest {
    /// Hash the exact bytes of every source before grouping identical content.
    /// Repeated source keys are ambiguous and rejected even if the bytes agree.
    pub fn build(holds: &HoldManager, items: &[ExportItem<'_>]) -> Result<Self, ManifestError> {
        check_count(items.len())?;
        // Bound total hashing work even when all the slices alias the same object.
        items
            .iter()
            .try_fold(0, |total, item| add_bytes(total, size(item.bytes)?))?;
        let mut entries: Vec<_> = items
            .iter()
            .map(|item| ManifestEntry {
                binding: item.binding,
                snapshot: item.snapshot,
                content: ItemDigest::from_bytes(item.item_id, item.bytes),
            })
            .collect();
        entries.sort_unstable_by_key(ManifestEntry::key);
        let index = index_entries(holds, &entries)?;
        Ok(Self {
            manifest_digest: digest(&entries, &index.duplicates)?,
            entries,
            duplicates: index.duplicates,
        })
    }

    /// Require the original case pin, exact active hold bindings and exactly one
    /// delivered object per primary. Never repair or re-sort incoming evidence.
    pub fn verify(
        &self,
        expected_digest: Digest,
        holds: &HoldManager,
        objects: &[ExportObject<'_>],
    ) -> Result<VerificationSummary, ManifestError> {
        check_count(self.entries.len())?;
        if objects.len() > self.entries.len() || self.duplicates.len() >= self.entries.len() {
            return Err(ManifestError::InvalidCount);
        }
        if self.manifest_digest != expected_digest
            || digest(&self.entries, &self.duplicates)? != expected_digest
        {
            return Err(ManifestError::DigestMismatch);
        }
        let mut index = index_entries(holds, &self.entries)?;
        if self.duplicates != index.duplicates {
            return Err(ManifestError::InvalidMapping);
        }
        let primary_count = index.primaries.len();
        if objects.len() != primary_count {
            return Err(ManifestError::InventoryMismatch);
        }
        for object in objects {
            // Removing each expected address once bounds bytes read by the
            // checked primary total and rejects repeated or unknown objects.
            let (_, length) = index
                .primaries
                .remove(&object.sha256.0)
                .ok_or(ManifestError::InventoryMismatch)?;
            if size(object.bytes)? != length
                || Digest(Sha256::digest(object.bytes).into()) != object.sha256
            {
                return Err(ManifestError::ContentMismatch);
            }
        }
        Ok(VerificationSummary {
            custodian_count: index.custodian_count,
            item_count: self.entries.len(),
            primary_count,
            duplicate_count: self.duplicates.len(),
            logical_bytes: index.logical_bytes,
            exported_bytes: index.exported_bytes,
        })
    }
}

fn check_count(count: usize) -> Result<(), ManifestError> {
    if !(1..=MAX_ITEMS).contains(&count) {
        return Err(ManifestError::InvalidCount);
    }
    Ok(())
}

fn size(bytes: &[u8]) -> Result<u64, ManifestError> {
    u64::try_from(bytes.len()).map_err(|_| ManifestError::SizeLimit)
}

fn add_bytes(total: u64, length: u64) -> Result<u64, ManifestError> {
    total
        .checked_add(length)
        .filter(|sum| length <= MAX_ITEM_BYTES && *sum <= MAX_EXPORT_BYTES)
        .ok_or(ManifestError::SizeLimit)
}

#[derive(Default)]
struct Index {
    primaries: BTreeMap<[u8; 32], (ItemKey, u64)>,
    duplicates: BTreeMap<ItemKey, ItemKey>,
    custodian_count: usize,
    logical_bytes: u64,
    exported_bytes: u64,
}

/// Independently derive the complete mapping from the ordered evidence. Validate
/// provenance before grouping so a duplicate cannot bypass a hold check.
fn index_entries(holds: &HoldManager, entries: &[ManifestEntry]) -> Result<Index, ManifestError> {
    let case_id = entries
        .first()
        .ok_or(ManifestError::InvalidCount)?
        .binding
        .scope
        .case_id;
    let empty = Digest(Sha256::digest(b"").into());
    let mut index = Index::default();
    let mut snapshots = BTreeMap::new();
    let mut previous = None;
    for entry in entries {
        let binding = entry.binding;
        let key = entry.key();
        if binding.scope.case_id != case_id
            || !holds
                .get(binding.hold_id)
                .is_some_and(|hold| hold.release.is_none() && hold.binding == binding)
        {
            return Err(ManifestError::HoldMismatch);
        }
        let snapshot = entry.snapshot;
        if snapshot.case_id != case_id
            || snapshot.custodian_id != key.custodian_id
            || snapshot.hold_epoch == 0
            || snapshot.max_indexable_bytes == 0
            || snapshots
                .insert(key.custodian_id, snapshot)
                .is_some_and(|old| old != snapshot)
        {
            return Err(ManifestError::InvalidSnapshot);
        }
        let item = entry.content;
        if item.item_id <= 0
            || item.sha256 == Digest([0; 32])
            || (item.byte_count == 0) != (item.sha256 == empty)
        {
            return Err(ManifestError::InvalidItem);
        }
        if previous.is_some_and(|last| last >= key) {
            return Err(ManifestError::NonCanonicalOrder);
        }
        previous = Some(key);
        index.logical_bytes = add_bytes(index.logical_bytes, item.byte_count)?;
        if let Some(&(primary, length)) = index.primaries.get(&item.sha256.0) {
            if length != item.byte_count {
                return Err(ManifestError::InvalidItem);
            }
            index.duplicates.insert(key, primary);
        } else {
            index.exported_bytes = add_bytes(index.exported_bytes, item.byte_count)?;
            index
                .primaries
                .insert(item.sha256.0, (key, item.byte_count));
        }
    }
    index.custodian_count = snapshots.len();
    Ok(index)
}

/// V1 hashes a domain tag, row count, ordered rows, link count and ordered
/// (duplicate, primary) keys. Integers are 64-bit big-endian, hashes raw.
/// Zero search means mailbox-wide. Snapshot case and custodian must equal
/// the binding and are encoded once.
fn digest(
    entries: &[ManifestEntry],
    duplicates: &BTreeMap<ItemKey, ItemKey>,
) -> Result<Digest, ManifestError> {
    let mut hash = Sha256::new();
    hash.update(b"setjoin/ediscovery-export/v1\0");
    let count = u64::try_from(entries.len()).map_err(|_| ManifestError::InvalidCount)?;
    hash.update(count.to_be_bytes());
    for entry in entries {
        let binding = entry.binding;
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
        hash.update(entry.snapshot.hold_epoch.to_be_bytes());
        hash.update(entry.snapshot.max_indexable_bytes.to_be_bytes());
        hash.update(entry.content.item_id.to_be_bytes());
        hash.update(entry.content.byte_count.to_be_bytes());
        hash.update(entry.content.sha256.0);
    }
    let links = u64::try_from(duplicates.len()).map_err(|_| ManifestError::InvalidCount)?;
    hash.update(links.to_be_bytes());
    for (duplicate, primary) in duplicates {
        for key in [duplicate, primary] {
            hash.update(key.custodian_id.to_be_bytes());
            hash.update(key.mailbox_id.to_be_bytes());
            hash.update(key.item_id.to_be_bytes());
        }
    }
    Ok(Digest(hash.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ediscovery_hold::{HoldScope, ReleaseApproval};
    use ManifestError::*;

    const FIRST: HoldBinding = HoldBinding {
        hold_id: 3101,
        scope: HoldScope {
            case_id: 11,
            custodian_id: 22001,
            mailbox_id: 4401,
            search_id: Some(5501),
        },
        placed_at_unix_seconds: 66,
    };
    const SECOND: HoldBinding = HoldBinding {
        hold_id: 3102,
        scope: HoldScope {
            custodian_id: 22002,
            mailbox_id: 4402,
            search_id: None,
            ..FIRST.scope
        },
        ..FIRST
    };

    fn holds() -> HoldManager {
        let mut holds = HoldManager::default();
        holds.place(FIRST).unwrap();
        holds.place(SECOND).unwrap();
        holds
    }

    fn item(binding: HoldBinding, item_id: i64, bytes: &[u8]) -> ExportItem<'_> {
        ExportItem {
            binding,
            snapshot: HoldSnapshot {
                case_id: binding.scope.case_id,
                custodian_id: binding.scope.custodian_id,
                hold_epoch: 77,
                max_indexable_bytes: 88,
            },
            item_id,
            bytes,
        }
    }

    fn sources() -> [ExportItem<'static>; 4] {
        [
            item(SECOND, 1001, b"abc"),
            item(FIRST, 1003, b"abc"),
            item(FIRST, 1002, b""),
            item(FIRST, 1001, b"abc"),
        ]
    }

    fn object(bytes: &[u8]) -> ExportObject<'_> {
        ExportObject {
            sha256: Digest(Sha256::digest(bytes).into()),
            bytes,
        }
    }

    fn repin(manifest: &mut ExportManifest) -> Digest {
        manifest.manifest_digest = digest(&manifest.entries, &manifest.duplicates).unwrap();
        manifest.manifest_digest
    }

    #[test]
    fn canonical_v1_preserves_all_sources_and_reports_only_counts_and_sizes() {
        let holds = holds();
        let mut inputs = sources();
        let manifest = ExportManifest::build(&holds, &inputs).unwrap();
        inputs.reverse();
        assert!(manifest == ExportManifest::build(&holds, &inputs).unwrap());
        let pin =
            Digest::from_hex("d2df29198df33f08e27330bfd41b4f30e3ddd825dad2f821134870ae0fa30f61")
                .unwrap();
        assert_eq!(manifest.manifest_digest, pin);
        let rows = &manifest.entries;
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].binding, FIRST);
        assert_eq!(rows[3].binding, SECOND);
        assert_eq!(rows[0].content, ItemDigest::from_bytes(1001, b"abc"));
        assert_eq!(rows[0].content, rows[3].content);
        assert!(
            manifest.duplicates
                == BTreeMap::from([
                    (rows[2].key(), rows[0].key()),
                    (rows[3].key(), rows[0].key()),
                ])
        );
        let report = manifest
            .verify(pin, &holds, &[object(b""), object(b"abc")])
            .unwrap();
        assert_eq!(
            serde_json::to_value(report).unwrap(),
            serde_json::json!({
                "custodian_count": 2, "item_count": 4, "primary_count": 2,
                "duplicate_count": 2, "logical_bytes": 9, "exported_bytes": 3
            })
        );
    }

    #[test]
    fn inventory_is_exact_and_every_delivered_byte_is_checked() {
        let holds = holds();
        let manifest = ExportManifest::build(&holds, &sources()).unwrap();
        let check = |objects: &[ExportObject<'_>]| {
            manifest.verify(manifest.manifest_digest, &holds, objects)
        };
        let a = object(b"abc");
        let b = object(b"");
        assert!(check(&[a, b]).is_ok());
        assert_eq!(check(&[a]), Err(InventoryMismatch));
        assert_eq!(check(&[a, a]), Err(InventoryMismatch));
        assert_eq!(check(&[a, b, b]), Err(InventoryMismatch));
        assert_eq!(check(&[a, object(b"foreign")]), Err(InventoryMismatch));
        for bytes in [b"ab".as_slice(), b"abd", b"abcd"] {
            assert_eq!(
                check(&[b, ExportObject { bytes, ..a }]),
                Err(ContentMismatch)
            );
        }
    }

    #[test]
    fn original_pin_covers_hold_snapshot_content_provenance_and_mapping() {
        let holds = holds();
        let manifest = ExportManifest::build(&holds, &sources()).unwrap();
        let pin = manifest.manifest_digest;
        let objects = [object(b"abc"), object(b"")];
        let edits: &[fn(&mut ExportManifest)] = &[
            |m| m.entries[3].binding.hold_id += 1,
            |m| m.entries[3].binding.placed_at_unix_seconds += 1,
            |m| m.entries[3].binding.scope.case_id += 1,
            |m| m.entries[3].binding.scope.mailbox_id += 1,
            |m| m.entries[3].binding.scope.custodian_id += 1,
            |m| m.entries[3].binding.scope.search_id = Some(5501),
            |m| m.entries[3].snapshot.hold_epoch += 1,
            |m| m.entries[3].snapshot.max_indexable_bytes += 1,
            |m| m.entries[3].content.item_id += 1,
            |m| m.entries[3].content.sha256.0[0] ^= 1,
            |m| m.entries[3].content.byte_count += 1,
            |m| m.duplicates.clear(),
        ];
        for edit in edits {
            let mut changed = manifest.clone();
            edit(&mut changed);
            assert_eq!(changed.verify(pin, &holds, &objects), Err(DigestMismatch));
            assert_ne!(repin(&mut changed), pin);
            assert_eq!(changed.verify(pin, &holds, &objects), Err(DigestMismatch));
        }
    }

    #[test]
    fn even_rehashed_evidence_must_be_ordered_and_have_direct_canonical_links() {
        let holds = holds();
        let manifest = ExportManifest::build(&holds, &sources()).unwrap();
        let objects = [object(b"abc"), object(b"")];
        let rows = &manifest.entries;
        let duplicate = rows[3].key();
        for target in [
            duplicate,
            rows[2].key(),
            rows[1].key(),
            ItemKey {
                item_id: 9999,
                ..duplicate
            },
        ] {
            let mut changed = manifest.clone();
            changed.duplicates.insert(duplicate, target);
            let pin = repin(&mut changed);
            assert_eq!(changed.verify(pin, &holds, &objects), Err(InvalidMapping));
        }
        let mut changed = manifest.clone();
        changed.duplicates.clear();
        let pin = repin(&mut changed);
        assert_eq!(changed.verify(pin, &holds, &objects), Err(InvalidMapping));
        changed.entries.reverse();
        let pin = repin(&mut changed);
        assert_eq!(
            changed.verify(pin, &holds, &objects),
            Err(NonCanonicalOrder)
        );
    }

    #[test]
    fn every_duplicate_needs_an_exact_active_hold_in_the_same_case() {
        let mut holds = holds();
        let manifest = ExportManifest::build(&holds, &sources()).unwrap();
        let mut foreign = SECOND;
        foreign.hold_id = 3103;
        foreign.scope.case_id = 12;
        holds.place(foreign).unwrap();
        for binding in [
            foreign,
            HoldBinding {
                hold_id: 9999,
                ..SECOND
            },
            HoldBinding {
                placed_at_unix_seconds: 67,
                ..SECOND
            },
            HoldBinding {
                scope: HoldScope {
                    search_id: Some(1),
                    ..SECOND.scope
                },
                ..SECOND
            },
        ] {
            let mut inputs = sources();
            inputs[0] = item(binding, 1001, b"abc");
            assert_eq!(
                ExportManifest::build(&holds, &inputs).err(),
                Some(HoldMismatch)
            );
        }
        let approvals = [1, 2].map(|approver_id| ReleaseApproval {
            hold_id: SECOND.hold_id,
            request_id: 10,
            approver_id,
            approved_at_unix_seconds: 70,
        });
        holds.release(SECOND.hold_id, &approvals, 71).unwrap();
        assert_eq!(
            ExportManifest::build(&holds, &sources()).err(),
            Some(HoldMismatch)
        );
        assert_eq!(
            manifest.verify(
                manifest.manifest_digest,
                &holds,
                &[object(b""), object(b"abc")]
            ),
            Err(HoldMismatch)
        );
    }

    #[test]
    fn invalid_or_inconsistent_custodian_snapshots_block_the_whole_export() {
        let holds = holds();
        let snapshot = sources()[1].snapshot;
        for bad in [
            HoldSnapshot {
                case_id: 12,
                ..snapshot
            },
            HoldSnapshot {
                custodian_id: 22002,
                ..snapshot
            },
            HoldSnapshot {
                hold_epoch: 0,
                ..snapshot
            },
            HoldSnapshot {
                hold_epoch: 78,
                ..snapshot
            },
            HoldSnapshot {
                max_indexable_bytes: 0,
                ..snapshot
            },
            HoldSnapshot {
                max_indexable_bytes: 89,
                ..snapshot
            },
        ] {
            let mut inputs = sources();
            inputs[1].snapshot = bad;
            assert_eq!(
                ExportManifest::build(&holds, &inputs).err(),
                Some(InvalidSnapshot)
            );
        }
    }

    #[test]
    fn ambiguous_sources_and_impossible_content_metadata_fail_closed() {
        let holds = holds();
        let row = item(FIRST, 1, b"abc");
        for bytes in [b"abc", b"xyz"] {
            assert_eq!(
                ExportManifest::build(&holds, &[row, item(FIRST, 1, bytes)]).err(),
                Some(NonCanonicalOrder)
            );
        }
        assert_eq!(
            ExportManifest::build(&holds, &[item(FIRST, 0, b"")]).err(),
            Some(InvalidItem)
        );
        let manifest = ExportManifest::build(&holds, &sources()).unwrap();
        let original = manifest.entries[3].content;
        for content in [
            ItemDigest {
                sha256: Digest([0; 32]),
                ..original
            },
            ItemDigest {
                sha256: object(b"").sha256,
                ..original
            },
            ItemDigest {
                byte_count: 0,
                ..original
            },
            ItemDigest {
                byte_count: 4,
                ..original
            },
        ] {
            let mut changed = manifest.clone();
            changed.entries[3].content = content;
            let pin = repin(&mut changed);
            assert_eq!(changed.verify(pin, &holds, &[]), Err(InvalidItem));
        }
    }

    #[test]
    fn caps_include_all_duplicate_rows_and_bytes_before_deduplication() {
        let holds = holds();
        assert_eq!(ExportManifest::build(&holds, &[]).err(), Some(InvalidCount));
        let mut rows: Vec<_> = (1..=MAX_ITEMS)
            .map(|n| item(FIRST, i64::try_from(n).unwrap(), b"x"))
            .collect();
        let mut manifest = ExportManifest::build(&holds, &rows).unwrap();
        assert_eq!(
            manifest
                .verify(manifest.manifest_digest, &holds, &[object(b"x")])
                .unwrap()
                .item_count,
            MAX_ITEMS
        );
        rows.push(rows[0]);
        assert_eq!(
            ExportManifest::build(&holds, &rows).err(),
            Some(InvalidCount)
        );
        assert_eq!(
            manifest.verify(
                manifest.manifest_digest,
                &holds,
                &vec![object(b"x"); MAX_ITEMS + 1]
            ),
            Err(InvalidCount)
        );
        manifest.entries.push(manifest.entries[0]);
        assert_eq!(
            manifest.verify(manifest.manifest_digest, &holds, &[]),
            Err(InvalidCount)
        );

        assert_eq!(add_bytes(0, MAX_ITEM_BYTES + 1), Err(SizeLimit));
        assert_eq!(add_bytes(u64::MAX, 1), Err(SizeLimit));
        assert_eq!(
            add_bytes(MAX_EXPORT_BYTES - MAX_ITEM_BYTES, MAX_ITEM_BYTES),
            Ok(MAX_EXPORT_BYTES)
        );
        let mut oversized = ExportManifest::build(&holds, &rows[..9]).unwrap();
        for entry in &mut oversized.entries {
            entry.content.byte_count = MAX_ITEM_BYTES;
        }
        let pin = repin(&mut oversized);
        assert_eq!(
            oversized.verify(pin, &holds, &[object(b"x")]),
            Err(SizeLimit)
        );
    }

    #[test]
    fn shared_input_slices_are_charged_once_per_source() {
        // 257 distinct rows exceed 512 MiB while the fixture only allocates 2 MiB.
        let bytes = vec![0; 2 * 1024 * 1024];
        let rows: Vec<_> = (1..=257).map(|id| item(FIRST, id, &bytes)).collect();
        assert_eq!(
            ExportManifest::build(&holds(), &rows).err(),
            Some(SizeLimit)
        );
    }
}
