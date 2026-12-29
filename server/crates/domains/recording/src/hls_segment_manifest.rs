//! Shared HLS/DASH fragmented MP4 segment index for one Meet recording.
//! Times use the recording's presentation clock in integer microseconds.
//! The caller supplies a trusted capture inventory and independently measures
//! the stored media for verification. This module performs no I/O.
//!
//! Each authorization callback must check the authenticated actor's current
//! grant for the exact recording and operation, returning None on denial.
//! Keep the underlying fence through use. A manifest grants no media access.

#![forbid(unsafe_code)]

use crate::transcript_retention_plan::LegalHold;
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{Digest, RecordingId},
};
use std::sync::Arc;

pub const MAX_SEGMENTS: usize = 86_400;
pub const MAX_SEGMENT_DURATION_US: u64 = 60_000_000;
pub const MAX_TOTAL_DURATION_US: u64 = 86_400_000_000;

/// Current trusted authorization and aggregate hold state for the recording.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestFence {
    pub recording: RecordingId,
    pub authority: AuthorityKey,
    pub hold: LegalHold,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub sequence: u64,
    pub pts_us: u64,
    pub duration_us: u64,
    /// Exactly 64 lowercase hexadecimal digits. All zeroes means missing.
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestEntry {
    /// A single basename within the recording's own namespace.
    pub filename: String,
    pub segment: Segment,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestError {
    Unauthorized,
    UnknownHold,
    HoldChanged,
    Empty,
    TooManySegments,
    InvalidSequence { index: usize },
    InvalidPts { index: usize },
    InvalidDuration { index: usize },
    TotalDurationExceeded,
    InvalidDigest { index: usize },
    CountMismatch,
    EntryMismatch { index: usize },
    UnverifiedContent { index: usize },
}

#[derive(Debug, PartialEq, Eq)]
pub struct SegmentManifest {
    fence: ManifestFence,
    entries: Arc<[ManifestEntry]>,
    total_duration_us: u64,
}

fn check_fence(
    recording: RecordingId,
    authority: AuthorityKey,
    authorize: impl FnOnce(RecordingId) -> Option<ManifestFence>,
) -> Result<ManifestFence, ManifestError> {
    let current = authorize(recording).ok_or(ManifestError::Unauthorized)?;
    if current.recording != recording
        || !matches!(authority.scope, ResourceScope::Meeting(_))
        || !(1..=i64::MAX as u64).contains(&authority.generation.0)
        || authority.check_current(current.authority).is_err()
    {
        return Err(ManifestError::Unauthorized);
    }
    if current.hold == LegalHold::Unknown {
        return Err(ManifestError::UnknownHold);
    }
    Ok(current)
}

/// One continuous rendition. The first sequence and PTS may be nonzero.
/// Reject discontinuities in supplied order, including missing fragments.
pub fn build_segment_manifest(
    recording: RecordingId,
    authority: AuthorityKey,
    segments: &[Segment],
    authorize: impl FnOnce(RecordingId) -> Option<ManifestFence>,
) -> Result<SegmentManifest, ManifestError> {
    let fence = check_fence(recording, authority, authorize)?;
    if segments.is_empty() {
        return Err(ManifestError::Empty);
    }
    if segments.len() > MAX_SEGMENTS {
        return Err(ManifestError::TooManySegments);
    }

    let mut entries = Vec::with_capacity(segments.len());
    let mut previous: Option<u64> = None;
    let mut next_pts = None;
    let mut total_duration_us = 0_u64;
    for (index, segment) in segments.iter().enumerate() {
        if previous.is_some_and(|seq| seq.checked_add(1) != Some(segment.sequence)) {
            return Err(ManifestError::InvalidSequence { index });
        }
        if next_pts.is_some_and(|pts| pts != segment.pts_us) {
            return Err(ManifestError::InvalidPts { index });
        }
        if !(1..=MAX_SEGMENT_DURATION_US).contains(&segment.duration_us) {
            return Err(ManifestError::InvalidDuration { index });
        }
        next_pts = Some(
            segment
                .pts_us
                .checked_add(segment.duration_us)
                .ok_or(ManifestError::InvalidPts { index })?,
        );
        total_duration_us = total_duration_us
            .checked_add(segment.duration_us)
            .filter(|&total| total <= MAX_TOTAL_DURATION_US)
            .ok_or(ManifestError::TotalDurationExceeded)?;
        let digest = Digest::from_hex(&segment.sha256)
            .map_err(|_| ManifestError::InvalidDigest { index })?;
        if digest.0 == [0; 32] {
            return Err(ManifestError::InvalidDigest { index });
        }
        entries.push(ManifestEntry {
            filename: format!("seg-{:020}.m4s", segment.sequence),
            segment: segment.clone(),
        });
        previous = Some(segment.sequence);
    }
    Ok(SegmentManifest {
        fence,
        entries: entries.into(),
        total_duration_us,
    })
}

impl SegmentManifest {
    pub(super) fn recording(&self) -> RecordingId {
        self.fence.recording
    }

    pub(super) fn meeting_scope(&self) -> ResourceScope {
        self.fence.authority.scope
    }

    pub fn entries(&self) -> &[ManifestEntry] {
        &self.entries
    }

    pub(super) fn shared_entries(&self) -> Arc<[ManifestEntry]> {
        Arc::clone(&self.entries)
    }

    pub fn total_duration_us(&self) -> u64 {
        self.total_duration_us
    }

    /// A pin covers the entire manifest and every referenced fragment.
    pub fn legal_hold_pinned(&self) -> bool {
        self.fence.hold == LegalHold::Active
    }

    /// Check the complete ordered inventory before requesting any media digests.
    /// The trusted reader must hash the stored bytes for the supplied recording
    /// and generated basename, returning None on any failure. Never resolve an
    /// observed filename as a path. Rebuild on a hold change.
    pub fn verify(
        &self,
        observed: &[ManifestEntry],
        authorize: impl FnOnce(RecordingId) -> Option<ManifestFence>,
        mut read_sha256: impl FnMut(RecordingId, &str) -> Option<Digest>,
    ) -> Result<(), ManifestError> {
        let current = check_fence(self.fence.recording, self.fence.authority, authorize)?;
        if current.hold != self.fence.hold {
            return Err(ManifestError::HoldChanged);
        }
        if observed.len() != self.entries.len() {
            return Err(ManifestError::CountMismatch);
        }
        for (index, (expected, actual)) in self.entries.iter().zip(observed).enumerate() {
            if expected != actual {
                return Err(ManifestError::EntryMismatch { index });
            }
        }
        for (index, entry) in self.entries.iter().enumerate() {
            let expected = Digest::from_hex(&entry.segment.sha256)
                .map_err(|_| ManifestError::InvalidDigest { index })?;
            if read_sha256(current.recording, &entry.filename) != Some(expected) {
                return Err(ManifestError::UnverifiedContent { index });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{ActorId, Generation, MeetingId};

    const A: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const B: &str = "cb8379ac2098aa165029e3938a51da0bcecfc008fd6795f401178647f96c5b34";

    fn fence() -> ManifestFence {
        ManifestFence {
            recording: RecordingId::new(1).unwrap(),
            authority: AuthorityKey {
                actor: ActorId::new(2).unwrap(),
                scope: ResourceScope::Meeting(MeetingId::new(3).unwrap()),
                generation: Generation(4),
            },
            hold: LegalHold::Clear,
        }
    }

    fn segment(sequence: u64, pts_us: u64, duration_us: u64, sha256: &str) -> Segment {
        Segment {
            sequence,
            pts_us,
            duration_us,
            sha256: sha256.into(),
        }
    }

    fn build(segments: &[Segment]) -> Result<SegmentManifest, ManifestError> {
        let f = fence();
        build_segment_manifest(f.recording, f.authority, segments, |_| Some(f))
    }

    #[test]
    fn deterministic_continuous_rendition_with_short_final_fragment() -> Result<(), ManifestError> {
        let input = [segment(7, 90, 10, A), segment(8, 100, 1, B)];
        let manifest = build(&input)?;
        assert_eq!(manifest, build(&input)?);
        assert_eq!(manifest.total_duration_us(), 11);
        assert!(!manifest.legal_hold_pinned());
        let observed = [
            ManifestEntry {
                filename: "seg-00000000000000000007.m4s".into(),
                segment: segment(7, 90, 10, A),
            },
            ManifestEntry {
                filename: "seg-00000000000000000008.m4s".into(),
                segment: segment(8, 100, 1, B),
            },
        ];
        assert_eq!(manifest.entries(), observed);
        let mut reads = Vec::new();
        manifest.verify(
            &observed,
            |_| Some(fence()),
            |recording, filename| {
                assert_eq!(recording, fence().recording);
                reads.push(filename.to_owned());
                match filename {
                    "seg-00000000000000000007.m4s" => Digest::from_hex(A).ok(),
                    "seg-00000000000000000008.m4s" => Digest::from_hex(B).ok(),
                    _ => None,
                }
            },
        )?;
        assert_eq!(reads, observed.map(|row| row.filename));
        Ok(())
    }

    #[test]
    fn matching_metadata_cannot_mask_missing_or_modified_media() -> Result<(), ManifestError> {
        let manifest = build(&[segment(0, 0, 1, A), segment(1, 1, 1, B)])?;
        for second in [None, Some(Digest::from_hex(A).unwrap())] {
            let mut digests = [Digest::from_hex(A).ok(), second].into_iter();
            assert_eq!(
                manifest.verify(
                    manifest.entries(),
                    |_| Some(fence()),
                    |_, _| digests.next().flatten()
                ),
                Err(ManifestError::UnverifiedContent { index: 1 })
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_missing_repeated_reversed_and_wrapped_sequences() {
        for (first, second) in [(1, 3), (1, 1), (2, 1), (u64::MAX, 0)] {
            assert_eq!(
                build(&[segment(first, 0, 1, A), segment(second, 1, 1, B)]),
                Err(ManifestError::InvalidSequence { index: 1 })
            );
        }
    }

    #[test]
    fn checks_gaps_overlaps_regressions_and_exclusive_end() -> Result<(), ManifestError> {
        for pts in [9, 10, 11, 13] {
            assert_eq!(
                build(&[segment(0, 10, 2, A), segment(1, pts, 1, B)]),
                Err(ManifestError::InvalidPts { index: 1 })
            );
        }
        let last = build(&[segment(u64::MAX, u64::MAX - 1, 1, A)])?;
        assert_eq!(last.entries()[0].filename, "seg-18446744073709551615.m4s");
        assert_eq!(
            build(&[segment(0, u64::MAX, 1, A)]),
            Err(ManifestError::InvalidPts { index: 0 })
        );
        Ok(())
    }

    #[test]
    fn enforces_fragment_and_recording_duration_caps() -> Result<(), ManifestError> {
        for duration in [0, MAX_SEGMENT_DURATION_US + 1, u64::MAX] {
            assert_eq!(
                build(&[segment(0, 0, duration, A)]),
                Err(ManifestError::InvalidDuration { index: 0 })
            );
        }
        let duration = MAX_SEGMENT_DURATION_US;
        let count = MAX_TOTAL_DURATION_US / duration;
        let mut input: Vec<_> = (0..count)
            .map(|i| segment(i, i * duration, duration, A))
            .collect();
        assert_eq!(build(&input)?.total_duration_us(), MAX_TOTAL_DURATION_US);
        input.push(segment(count, MAX_TOTAL_DURATION_US, 1, B));
        assert_eq!(build(&input), Err(ManifestError::TotalDurationExceeded));
        Ok(())
    }

    #[test]
    fn bounds_count_before_processing_segments() -> Result<(), ManifestError> {
        assert_eq!(build(&[]), Err(ManifestError::Empty));
        let mut input: Vec<_> = (0..MAX_SEGMENTS as u64)
            .map(|i| segment(i, i, 1, A))
            .collect();
        assert_eq!(build(&input)?.entries().len(), MAX_SEGMENTS);
        input.push(segment(0, 0, 0, ""));
        assert_eq!(build(&input), Err(ManifestError::TooManySegments));
        Ok(())
    }

    #[test]
    fn requires_canonical_nonzero_sha256() {
        for bad in [
            String::new(),
            "a".repeat(63),
            "a".repeat(65),
            "0".repeat(64),
            "g".repeat(64),
            "é".repeat(32),
            A.to_uppercase(),
            format!("{A}\n"),
        ] {
            assert_eq!(
                build(&[segment(0, 0, 1, &bad)]),
                Err(ManifestError::InvalidDigest { index: 0 })
            );
        }
    }

    #[test]
    fn refuses_any_filename_substitution_without_resolving_paths() -> Result<(), ManifestError> {
        let manifest = build(&[segment(1, 0, 1, A)])?;
        let mut observed = manifest.entries().to_vec();
        for name in [
            "../other.m4s",
            r"..\other.m4s",
            "/other.m4s",
            "%2e%2e%2fother.m4s",
            "other.m4s\0",
            "seg-00000000000000000002.m4s",
        ] {
            observed[0].filename = name.into();
            assert_eq!(
                manifest.verify(&observed, |_| Some(fence()), no_read),
                Err(ManifestError::EntryMismatch { index: 0 })
            );
        }
        Ok(())
    }

    fn no_read(_: RecordingId, _: &str) -> Option<Digest> {
        panic!("invalid manifests must fail before media access")
    }

    #[test]
    fn rejects_count_order_metadata_and_digest_drift() -> Result<(), ManifestError> {
        let manifest = build(&[segment(0, 0, 2, A), segment(1, 2, 2, B)])?;
        let check = |rows: &[ManifestEntry]| manifest.verify(rows, |_| Some(fence()), no_read);
        let mut rows = manifest.entries().to_vec();
        assert_eq!(check(&rows[..1]), Err(ManifestError::CountMismatch));
        for changed in [
            segment(2, 2, 2, B),
            segment(1, 3, 2, B),
            segment(1, 2, 1, B),
            segment(1, 2, 2, A),
            segment(1, 2, 2, &B.to_uppercase()),
        ] {
            rows[1].segment = changed;
            assert_eq!(check(&rows), Err(ManifestError::EntryMismatch { index: 1 }));
        }
        rows.clone_from_slice(manifest.entries());
        rows.swap(0, 1);
        assert_eq!(check(&rows), Err(ManifestError::EntryMismatch { index: 0 }));
        rows.push(rows[0].clone());
        assert_eq!(check(&rows), Err(ManifestError::CountMismatch));
        Ok(())
    }

    #[test]
    fn authorization_precedes_validation_and_is_rechecked() -> Result<(), ManifestError> {
        let f = fence();
        let manifest = build(&[segment(0, 0, 1, A)])?;
        let mut other_recording = f;
        other_recording.recording = RecordingId::new(5).unwrap();
        let mut other_actor = f;
        other_actor.authority.actor = ActorId::new(6).unwrap();
        let mut other_meeting = f;
        other_meeting.authority.scope = ResourceScope::Meeting(MeetingId::new(7).unwrap());
        let mut stale = f;
        stale.authority.generation = Generation(5);
        for current in [
            None,
            Some(other_recording),
            Some(other_actor),
            Some(other_meeting),
            Some(stale),
        ] {
            assert_eq!(
                build_segment_manifest(f.recording, f.authority, &[], |_| current),
                Err(ManifestError::Unauthorized)
            );
            assert_eq!(
                manifest.verify(&[], |_| current, no_read),
                Err(ManifestError::Unauthorized)
            );
        }
        for generation in [0, u64::MAX] {
            let mut invalid = f;
            invalid.authority.generation = Generation(generation);
            assert_eq!(
                build_segment_manifest(f.recording, invalid.authority, &[], |_| Some(invalid)),
                Err(ManifestError::Unauthorized)
            );
        }
        Ok(())
    }

    #[test]
    fn pins_all_fragments_and_fails_closed_on_hold_changes() -> Result<(), ManifestError> {
        let clear = fence();
        let active = ManifestFence {
            hold: LegalHold::Active,
            ..clear
        };
        let unknown = ManifestFence {
            hold: LegalHold::Unknown,
            ..clear
        };
        let input = [segment(0, 0, 1, A), segment(1, 1, 1, B)];
        let plan = |current| {
            build_segment_manifest(clear.recording, clear.authority, &input, |_| Some(current))
        };
        assert_eq!(plan(unknown), Err(ManifestError::UnknownHold));
        let held = plan(active)?;
        assert!(held.legal_hold_pinned());
        let free = plan(clear)?;
        let rows = free.entries();
        let mut digests = [A, B].into_iter();
        held.verify(
            rows,
            |_| Some(active),
            |_, _| Digest::from_hex(digests.next()?).ok(),
        )?;
        assert_eq!(
            held.verify(rows, |_| Some(clear), no_read),
            Err(ManifestError::HoldChanged)
        );
        assert_eq!(
            free.verify(rows, |_| Some(active), no_read),
            Err(ManifestError::HoldChanged)
        );
        assert_eq!(
            held.verify(rows, |_| Some(unknown), no_read),
            Err(ManifestError::UnknownHold)
        );
        Ok(())
    }
}
