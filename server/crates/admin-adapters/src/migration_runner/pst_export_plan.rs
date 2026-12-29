//! Offline New-MailboxExportRequest planning for one authorized mailbox snapshot.
//! The caller resolves folder IDs and supplies projected PST sizes including
//! overhead. The writer must still enforce the cap and hash the actual file.
#![forbid(unsafe_code)]

use jiff::Timestamp;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::fmt;

pub const MAX_VOLUME_BYTES: u64 = 50 * 1024 * 1024 * 1024;

pub struct ExportItem {
    /// Stable mailbox-local key, never a message header.
    pub id: i64,
    pub folder_id: i64,
    pub received_at: Timestamp,
    /// Recoverable Items, independent of the visible Deleted Items folder.
    pub in_dumpster: bool,
    pub planned_bytes: u64,
    pub content_sha256: [u8; 32],
}

pub struct ExportRequest {
    /// Inclusive lower bound on received time.
    pub received_from: Option<Timestamp>,
    /// Exclusive upper bound on received time.
    pub received_before: Option<Timestamp>,
    /// Exact folder IDs. An empty include set admits all folders.
    pub include_folders: BTreeSet<i64>,
    pub exclude_folders: BTreeSet<i64>,
    /// Like Exchange's -ExcludeDumpster, exclusion is opt-in.
    pub exclude_dumpster: bool,
    pub volume_cap_bytes: u64,
}

impl Default for ExportRequest {
    fn default() -> Self {
        Self {
            received_from: None,
            received_before: None,
            include_folders: BTreeSet::new(),
            exclude_folders: BTreeSet::new(),
            exclude_dumpster: false,
            volume_cap_bytes: MAX_VOLUME_BYTES,
        }
    }
}

impl ExportRequest {
    fn includes(&self, item: &ExportItem) -> bool {
        self.received_from
            .is_none_or(|from| item.received_at >= from)
            && self
                .received_before
                .is_none_or(|end| item.received_at < end)
            && (self.include_folders.is_empty() || self.include_folders.contains(&item.folder_id))
            && !self.exclude_folders.contains(&item.folder_id)
            && !(self.exclude_dumpster && item.in_dumpster)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    InvalidVolumeCap,
    InvalidDateRange,
    ItemTooLarge,
    DuplicateItemId,
    Overflow,
}

/// Private to the export workflow. Only the aggregate receipt is loggable.
#[derive(Eq, PartialEq)]
pub struct VolumeManifest {
    /// One-based sequence within this plan.
    pub number: u64,
    pub item_ids: Vec<i64>,
    pub planned_bytes: u64,
    /// Lowercase SHA-256 of the ordered snapshot records for this volume.
    pub manifest_sha256: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProgressReceipt {
    pub scanned_items: usize,
    pub planned_items: usize,
    pub planned_bytes: u64,
    pub volume_count: usize,
}

#[derive(Eq, PartialEq)]
pub struct ExportPlan {
    pub volumes: Vec<VolumeManifest>,
    pub receipt: ProgressReceipt,
}

impl fmt::Debug for ExportPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportPlan")
            .field("receipt", &self.receipt)
            .finish_non_exhaustive()
    }
}

struct PendingVolume {
    number: u64,
    item_ids: Vec<i64>,
    bytes: u64,
    hash: Sha256,
}

impl PendingVolume {
    fn new(number: u64) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"setjoin:pst-manifest:v1\0");
        hash.update(number.to_be_bytes());
        Self {
            number,
            item_ids: Vec::new(),
            bytes: 0,
            hash,
        }
    }

    fn push(&mut self, item: &ExportItem) -> Result<(), PlanError> {
        self.bytes = self
            .bytes
            .checked_add(item.planned_bytes)
            .ok_or(PlanError::Overflow)?;
        self.item_ids.push(item.id);
        // Fixed widths, big-endian integers and UTC epoch nanoseconds keep
        // the digest independent of platform, timezone and display format.
        self.hash.update(item.id.to_be_bytes());
        self.hash.update(item.folder_id.to_be_bytes());
        self.hash
            .update(item.received_at.as_nanosecond().to_be_bytes());
        self.hash.update([u8::from(item.in_dumpster)]);
        self.hash.update(item.planned_bytes.to_be_bytes());
        self.hash.update(item.content_sha256);
        Ok(())
    }

    fn finish(self) -> VolumeManifest {
        VolumeManifest {
            number: self.number,
            item_ids: self.item_ids,
            planned_bytes: self.bytes,
            manifest_sha256: format!("{:x}", self.hash.finalize()),
        }
    }
}

/// Pack whole items in ascending (received time, ID) order. No matches
/// produce an empty plan. A selected item must fit in a fresh volume and
/// its mailbox-local ID must be unique across the entire snapshot.
pub fn plan_export(request: &ExportRequest, items: &[ExportItem]) -> Result<ExportPlan, PlanError> {
    let cap = request.volume_cap_bytes;
    if !(1..=MAX_VOLUME_BYTES).contains(&cap) {
        return Err(PlanError::InvalidVolumeCap);
    }
    if let (Some(from), Some(end)) = (request.received_from, request.received_before) {
        if from >= end {
            return Err(PlanError::InvalidDateRange);
        }
    }

    let mut selected = Vec::new();
    for item in items.iter().filter(|item| request.includes(item)) {
        if item.planned_bytes > cap {
            return Err(PlanError::ItemTooLarge);
        }
        selected.push(item);
    }
    // A volume references each item by ID alone. Count only selected IDs,
    // but require them to resolve to one row in the complete snapshot.
    let ids: HashSet<_> = selected.iter().map(|item| item.id).collect();
    if ids.len() != selected.len() {
        return Err(PlanError::DuplicateItemId);
    }
    if !ids.is_empty() && selected.len() < items.len() {
        let occurrences = items.iter().filter(|item| ids.contains(&item.id)).count();
        if occurrences > selected.len() {
            return Err(PlanError::DuplicateItemId);
        }
    }
    selected.sort_unstable_by_key(|item| (item.received_at, item.id));
    let mut volumes = Vec::new();
    let mut current = PendingVolume::new(1);
    let mut planned_bytes = 0_u64;
    for item in &selected {
        planned_bytes = planned_bytes
            .checked_add(item.planned_bytes)
            .ok_or(PlanError::Overflow)?;
        let remaining = cap.checked_sub(current.bytes).ok_or(PlanError::Overflow)?;
        if item.planned_bytes > remaining {
            let next = current.number.checked_add(1).ok_or(PlanError::Overflow)?;
            volumes.push(current.finish());
            current = PendingVolume::new(next);
        }
        current.push(item)?;
    }
    if !current.item_ids.is_empty() {
        volumes.push(current.finish());
    }
    let receipt = ProgressReceipt {
        scanned_items: items.len(),
        planned_items: selected.len(),
        planned_bytes,
        volume_count: volumes.len(),
    };
    Ok(ExportPlan { volumes, receipt })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: i64, second: i64, planned_bytes: u64) -> ExportItem {
        ExportItem {
            id,
            folder_id: 7,
            received_at: Timestamp::constant(second, 0),
            in_dumpster: false,
            planned_bytes,
            content_sha256: [0; 32],
        }
    }

    #[test]
    fn filters_before_sizing_and_exclusions_win() -> Result<(), PlanError> {
        let request = ExportRequest {
            received_from: Some(Timestamp::UNIX_EPOCH),
            received_before: Some(Timestamp::constant(2, 0)),
            include_folders: BTreeSet::from([7, 8]),
            exclude_folders: BTreeSet::from([8]),
            exclude_dumpster: true,
            ..ExportRequest::default()
        };
        let items = [
            item(1, -1, u64::MAX),
            item(2, 0, 3),
            item(3, 1, 4),
            item(4, 2, u64::MAX),
            ExportItem {
                folder_id: 8,
                ..item(5, 1, 1)
            },
            ExportItem {
                folder_id: 9,
                ..item(6, 1, 1)
            },
            ExportItem {
                in_dumpster: true,
                ..item(7, 1, 1)
            },
        ];
        let plan = plan_export(&request, &items)?;
        assert!(matches!(plan.volumes.as_slice(), [v] if v.item_ids == [2, 3]));
        assert_eq!(
            plan.receipt,
            ProgressReceipt {
                scanned_items: 7,
                planned_items: 2,
                planned_bytes: 7,
                volume_count: 1,
            }
        );
        Ok(())
    }

    #[test]
    fn dumpster_exclusion_is_opt_in_and_no_matches_emit_no_volume() -> Result<(), PlanError> {
        let items = [ExportItem {
            in_dumpster: true,
            ..item(1, 0, 1)
        }];
        let mut request = ExportRequest::default();
        assert_eq!(plan_export(&request, &items)?.receipt.planned_items, 1);
        request.exclude_dumpster = true;
        let plan = plan_export(&request, &items)?;
        assert!(plan.volumes.is_empty());
        assert_eq!(plan.receipt.planned_items, 0);
        assert_eq!(plan.receipt.planned_bytes, 0);
        assert!(plan_export(&request, &[])?.volumes.is_empty());
        Ok(())
    }

    #[test]
    fn cap_and_range_are_checked_even_without_items() {
        assert_eq!(MAX_VOLUME_BYTES, 53_687_091_200);
        for volume_cap_bytes in [0, MAX_VOLUME_BYTES + 1, u64::MAX] {
            let request = ExportRequest {
                volume_cap_bytes,
                ..ExportRequest::default()
            };
            assert_eq!(plan_export(&request, &[]), Err(PlanError::InvalidVolumeCap));
        }
        for end in [Timestamp::UNIX_EPOCH, Timestamp::MIN] {
            let request = ExportRequest {
                received_from: Some(Timestamp::UNIX_EPOCH),
                received_before: Some(end),
                ..ExportRequest::default()
            };
            assert_eq!(plan_export(&request, &[]), Err(PlanError::InvalidDateRange));
        }
    }

    #[test]
    fn exact_limit_fits_and_oversized_items_fail_without_rollover() -> Result<(), PlanError> {
        let request = ExportRequest::default();
        let plan = plan_export(&request, &[item(1, 0, MAX_VOLUME_BYTES)])?;
        assert_eq!(plan.receipt.volume_count, 1);
        assert_eq!(plan.receipt.planned_bytes, MAX_VOLUME_BYTES);
        assert_eq!(
            plan_export(&request, &[item(1, 0, MAX_VOLUME_BYTES + 1)]),
            Err(PlanError::ItemTooLarge)
        );
        let small = ExportRequest {
            volume_cap_bytes: 4,
            ..request
        };
        for bytes in [5, u64::MAX] {
            assert_eq!(
                plan_export(&small, &[item(1, 0, 4), item(2, 1, bytes)]),
                Err(PlanError::ItemTooLarge)
            );
        }
        Ok(())
    }

    #[test]
    fn ordering_and_splits_are_independent_of_input_order() -> Result<(), PlanError> {
        let request = ExportRequest {
            volume_cap_bytes: 10,
            ..ExportRequest::default()
        };
        let mut items = [item(1, 1, 8), item(3, 0, 4), item(2, 0, 6), item(4, 2, 3)];
        let plan = plan_export(&request, &items)?;
        items.reverse();
        assert_eq!(plan, plan_export(&request, &items)?);
        let summary: Vec<_> = plan
            .volumes
            .iter()
            .map(|v| (v.number, v.planned_bytes, v.item_ids.as_slice()))
            .collect();
        assert_eq!(
            summary,
            [(1, 10, &[2, 3][..]), (2, 8, &[1][..]), (3, 3, &[4][..])]
        );
        assert_eq!(plan.receipt.planned_bytes, 21);
        Ok(())
    }

    #[test]
    fn duplicate_identity_across_volumes_is_rejected() {
        let items = [item(1, 0, MAX_VOLUME_BYTES), item(1, 1, 1)];
        assert_eq!(
            plan_export(&ExportRequest::default(), &items),
            Err(PlanError::DuplicateItemId)
        );
    }

    #[test]
    fn a_filtered_copy_still_makes_a_manifest_id_ambiguous() {
        let request = ExportRequest {
            received_from: Some(Timestamp::UNIX_EPOCH),
            received_before: Some(Timestamp::constant(2, 0)),
            include_folders: BTreeSet::from([7, 8]),
            exclude_folders: BTreeSet::from([8]),
            exclude_dumpster: true,
            ..ExportRequest::default()
        };
        for excluded in [
            ExportItem {
                folder_id: 8,
                ..item(42, 1, u64::MAX)
            },
            ExportItem {
                folder_id: 9,
                ..item(42, 1, 4)
            },
            ExportItem {
                in_dumpster: true,
                ..item(42, 1, 4)
            },
            item(42, -1, 4),
            item(42, 2, 4),
        ] {
            let mut items = [item(42, 1, 4), excluded];
            let expected = Err(PlanError::DuplicateItemId);
            assert_eq!(plan_export(&request, &items), expected);
            items.reverse();
            assert_eq!(plan_export(&request, &items), expected);
        }
    }

    #[test]
    fn selected_size_errors_take_precedence_over_duplicate_ids() {
        let request = ExportRequest::default();
        let mut items = [item(1, 0, 4), item(1, 1, 4), item(2, 2, u64::MAX)];
        assert_eq!(plan_export(&request, &items), Err(PlanError::ItemTooLarge));
        items.reverse();
        assert_eq!(plan_export(&request, &items), Err(PlanError::ItemTooLarge));
    }

    #[test]
    fn only_selected_ids_need_unique_snapshot_rows() -> Result<(), PlanError> {
        let request = ExportRequest {
            include_folders: BTreeSet::from([7]),
            volume_cap_bytes: 10,
            ..ExportRequest::default()
        };
        let mut items = [
            ExportItem {
                folder_id: 8,
                ..item(99, 0, u64::MAX)
            },
            ExportItem {
                folder_id: 9,
                ..item(99, 0, 4)
            },
            item(42, 1, 10),
            item(43, 2, 2),
        ];
        let empty = plan_export(&request, &items[..2])?;
        assert!(empty.volumes.is_empty());
        assert_eq!(empty.receipt.scanned_items, 2);
        items[0].id = 42;
        let conflict = plan_export(&request, &items);
        assert_eq!(conflict, Err(PlanError::DuplicateItemId));
        items[0].id = 99;
        let plan = plan_export(&request, &items)?;
        assert_eq!(
            plan.receipt,
            ProgressReceipt {
                scanned_items: 4,
                planned_items: 2,
                planned_bytes: 12,
                volume_count: 2,
            }
        );
        let volumes: Vec<_> = plan
            .volumes
            .iter()
            .map(|v| (v.number, v.planned_bytes, v.item_ids.as_slice()))
            .collect();
        assert_eq!(volumes, [(1, 10, &[42][..]), (2, 2, &[43][..])]);
        items.reverse();
        assert_eq!(plan_export(&request, &items)?, plan);
        Ok(())
    }

    #[test]
    fn manifest_matches_reference_and_binds_content_per_volume() -> Result<(), PlanError> {
        let request = ExportRequest {
            volume_cap_bytes: 10,
            ..ExportRequest::default()
        };
        let mut items = [item(42, 0, 10), item(43, 1, 1)];
        for (byte, value) in items[0].content_sha256.iter_mut().zip(0_u8..) {
            *byte = value;
        }
        let plan = plan_export(&request, &items)?;
        assert_eq!(
            plan.volumes.first().map(|v| v.manifest_sha256.as_str()),
            Some("fe7a2f0f8262cad15203e3c082ab36b9029cfcfa84df03a8efd572362c465d22")
        );
        items[0].content_sha256 = [1; 32];
        let changed = plan_export(&request, &items)?;
        assert!(matches!(
            (plan.volumes.as_slice(), changed.volumes.as_slice()),
            ([a, b], [changed_a, changed_b])
                if a.manifest_sha256 != changed_a.manifest_sha256 && b == changed_b
        ));
        Ok(())
    }

    #[test]
    fn debug_output_only_exposes_aggregate_progress() -> Result<(), PlanError> {
        let plan = plan_export(&ExportRequest::default(), &[item(987654, 0, 10)])?;
        assert_eq!(format!("{:?}", plan.receipt),
            "ProgressReceipt { scanned_items: 1, planned_items: 1, planned_bytes: 10, volume_count: 1 }");
        assert_eq!(
            format!("{plan:?}"),
            format!("ExportPlan {{ receipt: {:?}, .. }}", plan.receipt)
        );
        Ok(())
    }
}
