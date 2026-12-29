//! In-memory retention preview for one tenant's HLS/DASH segment references.
//! Read all inputs under one consistent fence. Recheck current grants, versions,
//! holds, consent and references under lock before applying any change. Only
//! global blob GC can authorize physical deletion. This module performs no I/O.
#![forbid(unsafe_code)]

use crate::abr_ladder_validator::MAX_RENDITIONS;
use crate::hls_segment_manifest::{
    build_segment_manifest, ManifestError, ManifestFence, Segment, MAX_SEGMENTS,
};
use crate::transcript_retention_plan::{LegalHold, Retention};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{Digest, RecordingId},
    recording::RecordingState,
};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

pub const MAX_RECORDINGS: usize = 1_024;
/// Bound the entire scan, including duplicates and protected references.
pub const MAX_SEGMENT_REFERENCES: usize = MAX_RENDITIONS * MAX_SEGMENTS;
pub const MAX_BATCH_SIZE: usize = 512;
const SECONDS_PER_DAY: i64 = 86_400;

#[derive(Clone, Copy)]
pub struct RecordingScope {
    pub recording: RecordingId,
    pub authority: AuthorityKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveConsent {
    Unknown,
    /// Includes withdrawals awaiting resolution.
    Disputed,
    Clear,
}

/// Trusted current facts for the exact recording. Include every rendition,
/// including fragments already published by an in-progress capture.
#[derive(Clone, Copy)]
pub struct RecordingSnapshot<'a> {
    pub tenant_id: i64,
    pub fence: ManifestFence,
    pub state: RecordingState,
    pub ended_at_secs: Option<i64>,
    pub retention: Retention,
    pub consent: ArchiveConsent,
    pub renditions: &'a [&'a [Segment]],
}

/// Aggregate protection outside the supplied inventory, including other
/// tenants, in-flight uploads and independent pins on the stored bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtherReferences {
    Unknown,
    Protected,
    Clear,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    Unauthorized,
    InvalidBatchSize,
    InvalidTime,
    InvalidRetention,
    TimestampOverflow,
    TooManyRecordings,
    DuplicateRecording,
    UnknownHold,
    UnknownConsent,
    InvalidRenditionCount,
    TooManyReferences,
    Manifest(ManifestError),
    UnknownReferences,
}

pub struct SweepBatch<'a> {
    pub tenant_id: i64,
    pub sha256: &'a [Digest],
}

pub struct RetentionGcPlan {
    tenant_id: i64,
    batch_size: NonZeroUsize,
    candidates: Vec<Digest>,
}

impl RetentionGcPlan {
    /// Unique candidates in ascending SHA-256 order. No empty batches.
    pub fn batches(&self) -> impl ExactSizeIterator<Item = SweepBatch<'_>> {
        self.candidates
            .chunks(self.batch_size.get())
            .map(|sha256| SweepBatch {
                tenant_id: self.tenant_id,
                sha256,
            })
    }
}

impl RecordingSnapshot<'_> {
    fn eligible(&self, now_secs: i64, grace_secs: i64) -> Result<bool, PlanError> {
        if self.fence.hold == LegalHold::Unknown {
            return Err(PlanError::UnknownHold);
        }
        if self.consent == ArchiveConsent::Unknown {
            return Err(PlanError::UnknownConsent);
        }
        if matches!(self.retention, Retention::Days(..=0)) {
            return Err(PlanError::InvalidRetention);
        }
        // An unfinished recording may lack an end time. Any supplied time
        // must still be valid before its references can protect the batch.
        match self.ended_at_secs {
            Some(end) if !(0..=now_secs).contains(&end) => return Err(PlanError::InvalidTime),
            None if self.state == RecordingState::Ready => return Err(PlanError::InvalidTime),
            _ => {}
        }
        let Retention::Days(days) = self.retention else {
            return Ok(false);
        };
        let delay = days
            .checked_mul(SECONDS_PER_DAY)
            .and_then(|duration| duration.checked_add(grace_secs))
            .ok_or(PlanError::TimestampOverflow)?;
        let Some(end) = self.ended_at_secs else {
            return Ok(false);
        };
        let sweep_at = end.checked_add(delay).ok_or(PlanError::TimestampOverflow)?;
        Ok(self.state == RecordingState::Ready
            && self.fence.hold == LegalHold::Clear
            && self.consent == ArchiveConsent::Clear
            && now_secs >= sweep_at)
    }
}

/// Use the authenticated tenant and server clock. Retention runs from capture
/// end in 24-hour days, followed by a positive grace period in seconds. The
/// exact end of grace is eligible. A release requires a fresh plan.
///
/// `authorize` checks current GC authority and returns the complete verified
/// inventory or None on denial. `other_references` must account for every
/// reference outside this scan. Incomplete evidence invalidates the whole plan.
pub fn plan_retention_gc<'a>(
    tenant_id: i64,
    scopes: &[RecordingScope],
    now_secs: i64,
    grace_secs: i64,
    batch_size: usize,
    mut authorize: impl FnMut(i64, RecordingId) -> Option<RecordingSnapshot<'a>>,
    mut other_references: impl FnMut(i64, Digest) -> OtherReferences,
) -> Result<RetentionGcPlan, PlanError> {
    if tenant_id <= 0 {
        return Err(PlanError::Unauthorized);
    }
    if now_secs < 0 || grace_secs <= 0 {
        return Err(PlanError::InvalidTime);
    }
    let batch_size = NonZeroUsize::new(batch_size)
        .filter(|n| n.get() <= MAX_BATCH_SIZE)
        .ok_or(PlanError::InvalidBatchSize)?;
    if scopes.len() > MAX_RECORDINGS {
        return Err(PlanError::TooManyRecordings);
    }

    // Bound the complete inventory before allocating manifests or indexing any digest.
    let mut snapshots = Vec::with_capacity(scopes.len());
    let mut seen = BTreeSet::new();
    let mut remaining = MAX_SEGMENT_REFERENCES;
    for scope in scopes {
        let RecordingScope {
            recording,
            authority,
        } = *scope;
        if !matches!(authority.scope, ResourceScope::Meeting(_))
            || !(1..=i64::MAX as u64).contains(&authority.generation.0)
        {
            return Err(PlanError::Unauthorized);
        }
        if !seen.insert(recording) {
            return Err(PlanError::DuplicateRecording);
        }
        let current = authorize(tenant_id, recording).ok_or(PlanError::Unauthorized)?;
        if current.tenant_id != tenant_id
            || current.fence.recording != recording
            || authority.check_current(current.fence.authority).is_err()
        {
            return Err(PlanError::Unauthorized);
        }
        let eligible = current.eligible(now_secs, grace_secs)?;
        if current.renditions.len() > MAX_RENDITIONS
            || (current.state == RecordingState::Ready && current.renditions.is_empty())
        {
            return Err(PlanError::InvalidRenditionCount);
        }
        for &segments in current.renditions {
            remaining = remaining
                .checked_sub(segments.len())
                .ok_or(PlanError::TooManyReferences)?;
        }
        snapshots.push((current, eligible));
    }

    let mut eligible_by_digest = BTreeMap::new();
    for (current, eligible) in snapshots {
        let fence = current.fence;
        for &segments in current.renditions {
            build_segment_manifest(fence.recording, fence.authority, segments, |_| Some(fence))
                .map_err(PlanError::Manifest)?;
            for (index, segment) in segments.iter().enumerate() {
                let digest = Digest::from_hex(&segment.sha256)
                    .map_err(|_| PlanError::Manifest(ManifestError::InvalidDigest { index }))?;
                // A single protected alias vetoes all expired copies, in either order.
                *eligible_by_digest.entry(digest.0).or_insert(true) &= eligible;
            }
        }
    }

    let mut candidates = Vec::new();
    for (bytes, eligible) in eligible_by_digest {
        if eligible {
            let digest = Digest(bytes);
            match other_references(tenant_id, digest) {
                OtherReferences::Clear => candidates.push(digest),
                OtherReferences::Protected => continue,
                OtherReferences::Unknown => return Err(PlanError::UnknownReferences),
            }
        }
    }
    Ok(RetentionGcPlan {
        tenant_id,
        batch_size,
        candidates,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{ActorId, Generation, MeetingId};

    const END: i64 = 100;
    const GRACE: i64 = 60;
    const DEADLINE: i64 = END + 86_400 + GRACE;

    fn segment(sequence: u64, byte: u8) -> Segment {
        Segment {
            sequence,
            pts_us: sequence,
            duration_us: 1,
            sha256: format!("{byte:02x}").repeat(32),
        }
    }

    fn snapshot<'a>(id: i64, renditions: &'a [&'a [Segment]]) -> RecordingSnapshot<'a> {
        RecordingSnapshot {
            tenant_id: 1,
            fence: ManifestFence {
                recording: RecordingId::new(id).unwrap(),
                authority: AuthorityKey {
                    actor: ActorId::new(2).unwrap(),
                    scope: ResourceScope::Meeting(MeetingId::new(3).unwrap()),
                    generation: Generation(4),
                },
                hold: LegalHold::Clear,
            },
            state: RecordingState::Ready,
            ended_at_secs: Some(END),
            retention: Retention::Days(1),
            consent: ArchiveConsent::Clear,
            renditions,
        }
    }

    fn scope(id: i64) -> RecordingScope {
        let fence = snapshot(id, &[]).fence;
        RecordingScope {
            recording: fence.recording,
            authority: fence.authority,
        }
    }

    fn plan(records: &[RecordingSnapshot<'_>], now: i64) -> Result<RetentionGcPlan, PlanError> {
        let scopes: Vec<_> = records
            .iter()
            .map(|r| scope(r.fence.recording.get()))
            .collect();
        plan_retention_gc(
            1,
            &scopes,
            now,
            GRACE,
            2,
            |_, id| records.iter().find(|r| r.fence.recording == id).copied(),
            |_, _| OtherReferences::Clear,
        )
    }

    #[test]
    fn retention_then_grace_from_capture_end() -> Result<(), PlanError> {
        let media: &[&[Segment]] = &[&[segment(0, 1)]];
        let mut record = snapshot(1, media);
        for now in [END, DEADLINE - GRACE, DEADLINE - 1] {
            assert_eq!(plan(&[record], now)?.batches().len(), 0);
        }
        assert_eq!(plan(&[record], DEADLINE)?.batches().len(), 1);
        record.retention = Retention::Indefinite;
        assert_eq!(plan(&[record], i64::MAX)?.batches().len(), 0);
        Ok(())
    }

    #[test]
    fn unique_sorted_tenant_batches_span_renditions_and_recordings() -> Result<(), PlanError> {
        let first = [segment(5, 3), segment(6, 2)];
        let second = [segment(5, 1), segment(6, 3)];
        let ladder: &[&[Segment]] = &[&first, &second];
        let single: &[&[Segment]] = &[&first];
        let a = snapshot(1, ladder);
        let b = snapshot(2, single);
        for records in [[a, b], [b, a]] {
            let result = plan(&records, DEADLINE)?;
            let mut batches = result.batches();
            assert_eq!(batches.len(), 2);
            let full = batches.next().unwrap();
            assert_eq!(full.tenant_id, 1);
            assert_eq!(full.sha256, [Digest([1; 32]), Digest([2; 32])]);
            let tail = batches.next().unwrap();
            assert_eq!(tail.tenant_id, 1);
            assert_eq!(tail.sha256, [Digest([3; 32])]);
            assert!(batches.next().is_none());
        }
        Ok(())
    }

    #[test]
    fn every_protected_alias_vetoes_its_digest_in_both_orders() -> Result<(), PlanError> {
        let expired: &[&[Segment]] = &[&[segment(0, 1), segment(1, 2)]];
        let shared: &[&[Segment]] = &[&[segment(0, 2), segment(1, 3)]];
        let a = snapshot(1, expired);
        let b = snapshot(2, shared);
        let check = |protected| -> Result<(), PlanError> {
            for records in [[a, protected], [protected, a]] {
                let result = plan(&records, DEADLINE)?;
                assert_eq!(result.batches().len(), 1);
                assert_eq!(result.batches().next().unwrap().sha256, [Digest([1; 32])]);
            }
            Ok(())
        };
        let mut held = b;
        held.fence.hold = LegalHold::Active;
        check(held)?;
        check(RecordingSnapshot {
            consent: ArchiveConsent::Disputed,
            ..b
        })?;
        check(RecordingSnapshot {
            ended_at_secs: Some(END + 1),
            ..b
        })?;
        check(RecordingSnapshot {
            retention: Retention::Indefinite,
            ..b
        })?;
        for state in [
            RecordingState::Requested,
            RecordingState::Active,
            RecordingState::Stopping,
            RecordingState::PendingIngest,
            RecordingState::Failed,
        ] {
            check(RecordingSnapshot { state, ..b })?;
            check(RecordingSnapshot {
                state,
                ended_at_secs: None,
                ..b
            })?;
        }
        Ok(())
    }

    #[test]
    fn external_pins_and_incomplete_reference_checks() -> Result<(), PlanError> {
        let media: &[&[Segment]] = &[&[segment(0, 1), segment(1, 2), segment(2, 1)]];
        let current = snapshot(1, media);
        let run = |status| {
            plan_retention_gc(
                1,
                &[scope(1)],
                DEADLINE,
                GRACE,
                1,
                |_, _| Some(current),
                |tenant, digest| {
                    assert_eq!(tenant, 1);
                    if digest == Digest([2; 32]) {
                        status
                    } else {
                        OtherReferences::Clear
                    }
                },
            )
        };
        let result = run(OtherReferences::Protected)?;
        assert_eq!(result.batches().len(), 1);
        assert_eq!(result.batches().next().unwrap().sha256, [Digest([1; 32])]);
        assert_eq!(
            run(OtherReferences::Unknown).err(),
            Some(PlanError::UnknownReferences)
        );
        Ok(())
    }

    #[test]
    fn rejects_missing_or_mismatched_grants_before_inventory_checks() {
        let deny = |tenant, expected, current| {
            let result = plan_retention_gc(
                tenant,
                &[expected],
                DEADLINE,
                GRACE,
                1,
                |_, _| current,
                |_, _| unreachable!(),
            );
            assert_eq!(result.err(), Some(PlanError::Unauthorized));
        };
        let current = snapshot(1, &[]);
        deny(0, scope(1), Some(current));
        deny(2, scope(1), Some(current));
        deny(1, scope(1), None);
        deny(1, scope(2), Some(current));
        let mut changed = scope(1);
        changed.authority.actor = ActorId::new(9).unwrap();
        deny(1, changed, Some(current));
        changed = scope(1);
        changed.authority.scope = ResourceScope::Meeting(MeetingId::new(9).unwrap());
        deny(1, changed, Some(current));
        changed.authority.scope = ResourceScope::User(changed.authority.actor);
        deny(
            1,
            changed,
            Some(RecordingSnapshot {
                fence: ManifestFence {
                    authority: changed.authority,
                    ..current.fence
                },
                ..current
            }),
        );
        for generation in [0, 5, i64::MAX as u64 + 1] {
            let mut expected = scope(1);
            expected.authority.generation = Generation(generation);
            let mut observed = current;
            if generation != 5 {
                observed.fence.authority = expected.authority;
            }
            deny(1, expected, Some(observed));
        }
    }

    #[test]
    fn unknown_safety_facts_or_bad_tail_abort_the_entire_scan() {
        let media: &[&[Segment]] = &[&[segment(0, 1)]];
        let a = snapshot(1, media);
        let mut b = snapshot(2, media);
        b.fence.hold = LegalHold::Unknown;
        assert_eq!(plan(&[a, b], DEADLINE).err(), Some(PlanError::UnknownHold));
        b.fence.hold = LegalHold::Clear;
        b.consent = ArchiveConsent::Unknown;
        assert_eq!(
            plan(&[a, b], DEADLINE).err(),
            Some(PlanError::UnknownConsent)
        );
        for invalid in [
            "0".repeat(64),
            "A".repeat(64),
            "f".repeat(63),
            "g".repeat(64),
        ] {
            let bad = [Segment {
                sha256: invalid,
                ..segment(0, 2)
            }];
            let inventory: &[&[Segment]] = &[&bad];
            let mut held = snapshot(2, inventory);
            held.fence.hold = LegalHold::Active;
            assert_eq!(
                plan(&[a, held], DEADLINE).err(),
                Some(PlanError::Manifest(ManifestError::InvalidDigest {
                    index: 0
                }))
            );
        }
        let broken = [segment(0, 1), segment(2, 2)];
        assert_eq!(
            plan(&[snapshot(1, &[&broken])], DEADLINE).err(),
            Some(PlanError::Manifest(ManifestError::InvalidSequence {
                index: 1
            }))
        );
    }

    #[test]
    fn malformed_non_ready_record_aborts_the_whole_plan() {
        let media: &[&[Segment]] = &[&[segment(0, 1)]];
        let expired = snapshot(1, media);
        let mut pending = snapshot(2, media);
        pending.state = RecordingState::Active;
        pending.ended_at_secs = None;
        for days in [-1, 0] {
            pending.retention = Retention::Days(days);
            assert_eq!(
                plan(&[expired, pending], DEADLINE).err(),
                Some(PlanError::InvalidRetention)
            );
        }
        pending.retention = Retention::Indefinite;
        for end in [-1, DEADLINE + 1] {
            pending.ended_at_secs = Some(end);
            assert_eq!(
                plan(&[expired, pending], DEADLINE).err(),
                Some(PlanError::InvalidTime)
            );
        }
    }

    #[test]
    fn non_ready_retention_overflow_aborts_the_whole_plan() {
        let media: &[&[Segment]] = &[&[segment(0, 1)]];
        let expired = snapshot(1, media);
        let mut pending = snapshot(2, &[]);
        pending.state = RecordingState::PendingIngest;
        for (days, end) in [(i64::MAX, None), (1, Some(i64::MAX - 86_400))] {
            pending.retention = Retention::Days(days);
            pending.ended_at_secs = end;
            assert_eq!(
                plan(&[expired, pending], i64::MAX).err(),
                Some(PlanError::TimestampOverflow)
            );
        }
    }

    #[test]
    fn invalid_time_and_arithmetic_overflow_never_expire() {
        let media: &[&[Segment]] = &[&[segment(0, 1)]];
        let mut r = snapshot(1, media);
        for end in [None, Some(-1), Some(DEADLINE + 1)] {
            r.ended_at_secs = end;
            assert_eq!(plan(&[r], DEADLINE).err(), Some(PlanError::InvalidTime));
        }
        r.ended_at_secs = Some(END);
        for days in [-1, 0] {
            r.retention = Retention::Days(days);
            assert_eq!(
                plan(&[r], DEADLINE).err(),
                Some(PlanError::InvalidRetention)
            );
        }
        for (days, end) in [(i64::MAX, END), (1, i64::MAX), (1, i64::MAX - 86_400)] {
            r.retention = Retention::Days(days);
            r.ended_at_secs = Some(end);
            assert_eq!(
                plan(&[r], i64::MAX).err(),
                Some(PlanError::TimestampOverflow)
            );
        }
    }

    #[test]
    fn counts_all_references_before_building_any_manifest() {
        // Reuse a single backing slice to exceed the scan limit by one.
        let large = vec![
            Segment {
                sha256: String::new(),
                ..segment(0, 1)
            };
            MAX_SEGMENTS
        ];
        let ladder = [large.as_slice(); MAX_RENDITIONS];
        let extra: &[&[Segment]] = &[&[segment(0, 1)]];
        let mut held = snapshot(1, &ladder);
        held.fence.hold = LegalHold::Active;
        assert_eq!(
            plan(&[held, snapshot(2, extra)], DEADLINE).err(),
            Some(PlanError::TooManyReferences)
        );
    }

    #[test]
    fn rejects_invalid_limits_and_duplicate_or_empty_archives() {
        let run = |scopes: &[RecordingScope], now, grace, size| {
            plan_retention_gc(
                1,
                scopes,
                now,
                grace,
                size,
                |_, _| unreachable!(),
                |_, _| unreachable!(),
            )
            .err()
        };
        assert_eq!(run(&[], DEADLINE, GRACE, MAX_BATCH_SIZE), None);
        for size in [0, MAX_BATCH_SIZE + 1, usize::MAX] {
            assert_eq!(
                run(&[], DEADLINE, GRACE, size),
                Some(PlanError::InvalidBatchSize)
            );
        }
        for (now, grace) in [(-1, GRACE), (DEADLINE, 0), (DEADLINE, -1)] {
            assert_eq!(run(&[], now, grace, 1), Some(PlanError::InvalidTime));
        }
        assert_eq!(
            run(&vec![scope(1); MAX_RECORDINGS + 1], DEADLINE, GRACE, 1),
            Some(PlanError::TooManyRecordings)
        );
        let media = [segment(0, 1)];
        let inventory: &[&[Segment]] = &[&media];
        let a = snapshot(1, inventory);
        assert_eq!(
            plan(&[a, a], DEADLINE).err(),
            Some(PlanError::DuplicateRecording)
        );
        let excess = [&media[..]; MAX_RENDITIONS + 1];
        for renditions in [&[][..], &excess[..]] {
            assert_eq!(
                plan(&[snapshot(1, renditions)], DEADLINE).err(),
                Some(PlanError::InvalidRenditionCount)
            );
        }
    }
}
