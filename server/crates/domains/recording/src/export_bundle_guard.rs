//! In-memory export manifest for one immutable recording. Keep the grant,
//! consent review and exact media versions fenced through delivery. Rebuild
//! on change. This plan grants no access and contains no storage paths.
#![forbid(unsafe_code)]

use crate::dvr_seek_window::MAX_CONSENT_GAPS;
use crate::hls_segment_manifest::{
    Segment, MAX_SEGMENTS, MAX_SEGMENT_DURATION_US, MAX_TOTAL_DURATION_US,
};
use setjoin_contracts::ids::{Digest, RecordingId};
use std::collections::HashSet;
use std::ops::Range;

pub const MAX_TRACKS: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportScope {
    pub tenant_id: i64,
    pub recording: RecordingId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackConsent {
    Unchecked,
    Unconsented,
    Withdrawn,
    Granted,
}

/// Trusted capture bounds detect missing leading and trailing segments too.
#[derive(Clone, Copy)]
pub struct TrackReview {
    pub track_id: i64,
    pub first_sequence: u64,
    pub segment_count: usize,
    pub consent: TrackConsent,
}

/// Current export authorization for the complete inventory in capture order.
/// All intervals use the same half-open absolute presentation clock.
pub struct ExportReview<'a> {
    pub scope: ExportScope,
    pub recording_us: Range<u64>,
    /// True only after every track and all recording-wide gaps were checked.
    pub consent_checks_complete: bool,
    /// Ordered, disjoint, clipped to the recording. Any overlap masks a fragment.
    pub consent_gaps: &'a [Range<u64>],
    pub tracks: &'a [TrackReview],
    /// Trusted capture metadata grouped in the reviewed track order. Never
    /// use request-supplied timestamps to decide which media overlaps a gap.
    pub segments: &'a [ExportSegment],
}

pub struct ExportSegment {
    pub scope: ExportScope,
    pub track_id: i64,
    pub segment: Segment,
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentKey {
    pub scope: ExportScope,
    pub track_id: i64,
    pub sequence: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundleEntry {
    pub source: SegmentKey,
    pub pts_us: u64,
    pub duration_us: u64,
    pub bytes: u64,
    pub sha256: Digest,
}

pub struct ExportBundle {
    entries: Vec<BundleEntry>,
    total_bytes: u64,
}

impl ExportBundle {
    /// Slice positions are contiguous bundle ordinals. Source sequences and
    /// timestamps retain holes wherever consent required an omission.
    pub fn entries(&self) -> &[BundleEntry] {
        &self.entries
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleError {
    Unauthorized,
    InvalidByteCap,
    IncompleteConsent,
    InvalidWindow,
    InvalidGap,
    InvalidTrack,
    InvalidSegmentCount,
    InvalidSequence,
    InvalidTiming,
    InvalidDigest,
    InvalidSize,
    ByteCapExceeded,
    NothingExportable,
    UnverifiedContent,
    Capacity,
}

impl ExportReview<'_> {
    fn validate(&self, scope: ExportScope) -> Result<(), BundleError> {
        if self.scope != scope {
            return Err(BundleError::Unauthorized);
        }
        if !self.consent_checks_complete {
            return Err(BundleError::IncompleteConsent);
        }
        if !matches!(
            self.recording_us.end.checked_sub(self.recording_us.start),
            Some(1..=MAX_TOTAL_DURATION_US)
        ) {
            return Err(BundleError::InvalidWindow);
        }
        if self.consent_gaps.len() > MAX_CONSENT_GAPS {
            return Err(BundleError::InvalidGap);
        }
        let mut cursor = self.recording_us.start;
        for gap in self.consent_gaps {
            if gap.is_empty() || gap.start < cursor || gap.end > self.recording_us.end {
                return Err(BundleError::InvalidGap);
            }
            cursor = gap.end;
        }

        if !(1..=MAX_TRACKS).contains(&self.tracks.len()) {
            return Err(BundleError::InvalidTrack);
        }
        let mut remaining = self.segments.len();
        if !(1..=MAX_SEGMENTS).contains(&remaining) {
            return Err(BundleError::InvalidSegmentCount);
        }
        let mut ids = HashSet::new();
        ids.try_reserve(self.tracks.len())
            .map_err(|_| BundleError::Capacity)?;
        for track in self.tracks {
            if track.track_id <= 0 || !ids.insert(track.track_id) {
                return Err(BundleError::InvalidTrack);
            }
            if track.consent == TrackConsent::Unchecked {
                return Err(BundleError::IncompleteConsent);
            }
            remaining = remaining
                .checked_sub(track.segment_count)
                .filter(|_| track.segment_count != 0)
                .ok_or(BundleError::InvalidSegmentCount)?;
        }
        if remaining != 0 {
            return Err(BundleError::InvalidSegmentCount);
        }
        Ok(())
    }
}

/// Supply a trusted tenant cap on exported media bytes. The authorizer must
/// check live export rights and applicable holds for this exact scope and
/// return the complete current review, or None on denial or missing evidence.
///
/// Only after preflight, measure each included object independently by source
/// key. Bound the read by the supplied length, require EOF at that length and
/// return the observed byte count and SHA-256, or None on any failure.
pub fn build_export_bundle<'a>(
    scope: ExportScope,
    max_bytes: u64,
    authorize: impl FnOnce(ExportScope) -> Option<ExportReview<'a>>,
    mut measure: impl FnMut(SegmentKey, u64) -> Option<(u64, Digest)>,
) -> Result<ExportBundle, BundleError> {
    if scope.tenant_id <= 0 {
        return Err(BundleError::Unauthorized);
    }
    if max_bytes == 0 {
        return Err(BundleError::InvalidByteCap);
    }
    let review = authorize(scope).ok_or(BundleError::Unauthorized)?;
    review.validate(scope)?;

    let mut entries = Vec::new();
    entries
        .try_reserve_exact(review.segments.len())
        .map_err(|_| BundleError::Capacity)?;
    let mut total_bytes = 0_u64;
    let mut rows = review.segments.iter();
    for track in review.tracks {
        let mut next_pts = None;
        for offset in 0..track.segment_count {
            let row = rows.next().ok_or(BundleError::InvalidSegmentCount)?;
            if row.scope != scope {
                return Err(BundleError::Unauthorized);
            }
            if row.track_id != track.track_id {
                return Err(BundleError::InvalidTrack);
            }
            let part = &row.segment;
            let offset = u64::try_from(offset).map_err(|_| BundleError::InvalidSequence)?;
            if track.first_sequence.checked_add(offset) != Some(part.sequence) {
                return Err(BundleError::InvalidSequence);
            }
            let end = part
                .pts_us
                .checked_add(part.duration_us)
                .ok_or(BundleError::InvalidTiming)?;
            if !(1..=MAX_SEGMENT_DURATION_US).contains(&part.duration_us)
                || part.pts_us < review.recording_us.start
                || end > review.recording_us.end
                || next_pts.is_some_and(|pts| pts != part.pts_us)
            {
                return Err(BundleError::InvalidTiming);
            }
            next_pts = Some(end);
            let sha256 = Digest::from_hex(&part.sha256).map_err(|_| BundleError::InvalidDigest)?;
            if sha256.0 == [0; 32] {
                return Err(BundleError::InvalidDigest);
            }
            if row.bytes == 0 {
                return Err(BundleError::InvalidSize);
            }

            // Validate even excluded rows, but never read or charge their media.
            let gaps = review.consent_gaps;
            let next = gaps.partition_point(|gap| gap.end <= part.pts_us);
            if track.consent != TrackConsent::Granted
                || gaps.get(next).is_some_and(|gap| gap.start < end)
            {
                continue;
            }
            total_bytes = total_bytes
                .checked_add(row.bytes)
                .filter(|&n| n <= max_bytes)
                .ok_or(BundleError::ByteCapExceeded)?;
            entries.push(BundleEntry {
                source: SegmentKey {
                    scope,
                    track_id: track.track_id,
                    sequence: part.sequence,
                },
                pts_us: part.pts_us,
                duration_us: part.duration_us,
                bytes: row.bytes,
                sha256,
            });
        }
    }
    if entries.is_empty() {
        return Err(BundleError::NothingExportable);
    }
    for entry in &entries {
        if measure(entry.source, entry.bytes) != Some((entry.bytes, entry.sha256)) {
            return Err(BundleError::UnverifiedContent);
        }
    }
    Ok(ExportBundle {
        entries,
        total_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::slice::from_ref;
    use BundleError::*;
    use TrackConsent::*;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn scope() -> ExportScope {
        ExportScope {
            tenant_id: 9,
            recording: RecordingId::new(12).unwrap(),
        }
    }

    fn track(track_id: i64, segment_count: usize, consent: TrackConsent) -> TrackReview {
        TrackReview {
            track_id,
            first_sequence: 7,
            segment_count,
            consent,
        }
    }

    fn review<'a>(tracks: &'a [TrackReview], segments: &'a [ExportSegment]) -> ExportReview<'a> {
        ExportReview {
            scope: scope(),
            recording_us: 100..150,
            consent_checks_complete: true,
            consent_gaps: &[],
            tracks,
            segments,
        }
    }

    fn row(track_id: i64, index: u64) -> ExportSegment {
        ExportSegment {
            scope: scope(),
            track_id,
            segment: Segment {
                sequence: 7 + index,
                pts_us: 100 + index * 10,
                duration_us: 10,
                sha256: ABC.into(),
            },
            bytes: 3,
        }
    }

    fn rejected(review: ExportReview<'_>, cap: u64) -> Option<BundleError> {
        build_export_bundle(
            scope(),
            cap,
            |_| Some(review),
            |_, _| panic!("preflight failure must prevent all reads"),
        )
        .err()
    }

    #[test]
    fn only_verified_granted_media_enters_the_bundle() -> Result<(), BundleError> {
        let tracks = [
            track(2, 4, Granted),
            track(1, 1, Unconsented),
            track(3, 1, Withdrawn),
            track(4, 1, Granted),
        ];
        let rows = [
            row(2, 0),
            row(2, 1),
            row(2, 2),
            row(2, 3),
            row(1, 0),
            row(3, 0),
            row(4, 0),
        ];
        // Touching the gap is safe. Even one microsecond of overlap is not.
        let mut current = review(&tracks, &rows);
        current.consent_gaps = from_ref(&(110..121));
        let mut reads = Vec::new();
        let bundle = build_export_bundle(
            scope(),
            9,
            |requested| {
                assert_eq!(requested, scope());
                Some(current)
            },
            |key, limit| {
                assert_eq!(key.scope, scope());
                assert_eq!(limit, 3);
                reads.push((key.track_id, key.sequence));
                Some((3, Digest::from_hex(ABC).unwrap()))
            },
        )?;
        assert_eq!(reads, [(2, 7), (2, 10), (4, 7)]);
        assert_eq!(bundle.total_bytes(), 9);
        let entries: Vec<_> = bundle
            .entries()
            .iter()
            .map(|e| (e.source.track_id, e.source.sequence, e.pts_us))
            .collect();
        assert_eq!(entries, [(2, 7, 100), (2, 10, 130), (4, 7, 100)]);
        Ok(())
    }

    #[test]
    fn incomplete_review_blocks_granted_tracks_and_empty_results() {
        let rows = [row(1, 0), row(2, 0)];
        let tracks = [track(1, 1, Granted), track(2, 1, Withdrawn)];
        let mut current = review(&tracks, &rows);
        current.consent_checks_complete = false;
        assert_eq!(rejected(current, 6), Some(IncompleteConsent));
        let unchecked = [tracks[0], track(2, 1, Unchecked)];
        assert_eq!(
            rejected(review(&unchecked, &rows), 6),
            Some(IncompleteConsent)
        );

        let denied = [track(1, 1, Unconsented), tracks[1]];
        assert_eq!(rejected(review(&denied, &rows), 6), Some(NothingExportable));
        let mut masked = review(&tracks, &rows);
        masked.consent_gaps = from_ref(&(100..150));
        assert_eq!(rejected(masked, 6), Some(NothingExportable));
    }

    #[test]
    fn validates_policy_before_authorization_and_requires_live_access() {
        let denied =
            |scope, cap| build_export_bundle(scope, cap, |_| None, |_, _| unreachable!()).err();
        assert_eq!(denied(scope(), 0), Some(InvalidByteCap));
        assert_eq!(denied(scope(), 1), Some(Unauthorized));
        for tenant_id in [-1, 0] {
            let invalid = ExportScope {
                tenant_id,
                ..scope()
            };
            assert_eq!(
                build_export_bundle(invalid, 1, |_| unreachable!(), |_, _| unreachable!()).err(),
                Some(Unauthorized)
            );
        }
    }

    #[test]
    fn cannot_substitute_scope_even_on_excluded_media() {
        let tracks = [track(1, 1, Granted), track(2, 1, Withdrawn)];
        for other in [
            ExportScope {
                tenant_id: 10,
                ..scope()
            },
            ExportScope {
                recording: RecordingId::new(13).unwrap(),
                ..scope()
            },
        ] {
            let mut rows = [row(1, 0), row(2, 0)];
            let mut current = review(&tracks, &rows);
            current.scope = other;
            assert_eq!(rejected(current, 6), Some(Unauthorized));
            rows[1].scope = other;
            assert_eq!(rejected(review(&tracks, &rows), 6), Some(Unauthorized));
        }
    }

    #[test]
    fn requires_an_exact_bounded_track_inventory() {
        let rows = [row(1, 0), row(2, 0)];
        let first = track(1, 1, Granted);
        for tracks in [
            [first, track(1, 1, Withdrawn)],
            [first, track(0, 1, Granted)],
            [first, track(3, 1, Granted)],
            [track(2, 1, Granted), first],
        ] {
            assert_eq!(rejected(review(&tracks, &rows), 6), Some(InvalidTrack));
        }
        for count in [0, 1, 3, usize::MAX] {
            let tracks = [track(1, count, Granted)];
            assert_eq!(
                rejected(review(&tracks, &rows), 6),
                Some(InvalidSegmentCount)
            );
        }
        let many = vec![first; MAX_TRACKS + 1];
        assert_eq!(rejected(review(&many, &rows), 6), Some(InvalidTrack));
        let oversized = track(1, MAX_SEGMENTS + 1, Granted);
        let segments: Vec<_> = (0..=MAX_SEGMENTS).map(|_| row(1, 0)).collect();
        assert_eq!(
            rejected(review(&[oversized], &segments), 6),
            Some(InvalidSegmentCount)
        );
        assert_eq!(
            rejected(review(&[first], &[]), 6),
            Some(InvalidSegmentCount)
        );
    }

    #[test]
    fn requires_contiguous_source_sequences_and_timing_before_exclusion() {
        let mut tracks = [track(1, 2, Withdrawn)];
        for (first, second) in [(6, 7), (7, 7), (7, 6), (7, 9), (u64::MAX, 0)] {
            let mut rows = [row(1, 0), row(1, 1)];
            rows[0].segment.sequence = first;
            rows[1].segment.sequence = second;
            tracks[0].first_sequence = first.max(7);
            assert_eq!(rejected(review(&tracks, &rows), 6), Some(InvalidSequence));
        }
        tracks[0].first_sequence = 7;
        for (pts, duration) in [(109, 10), (111, 10), (110, 0), (110, 41), (u64::MAX, 1)] {
            let mut rows = [row(1, 0), row(1, 1)];
            rows[1].segment.pts_us = pts;
            rows[1].segment.duration_us = duration;
            assert_eq!(rejected(review(&tracks, &rows), 6), Some(InvalidTiming));
        }
    }

    #[test]
    fn rejects_invalid_recording_and_gap_evidence() {
        let tracks = [track(1, 1, Granted)];
        let rows = [row(1, 0)];
        for window in [100..100, 0..u64::MAX] {
            let mut current = review(&tracks, &rows);
            current.recording_us = window;
            assert_eq!(rejected(current, 3), Some(InvalidWindow));
        }
        for gaps in [
            vec![99..110, 110..111],
            vec![101..102, 103..103],
            vec![101..102, 149..151],
            vec![101..103, 102..104],
            vec![120..125, 110..115],
            vec![100..101; MAX_CONSENT_GAPS + 1],
        ] {
            let mut current = review(&tracks, &rows);
            current.consent_gaps = &gaps;
            assert_eq!(rejected(current, 3), Some(InvalidGap));
        }
    }

    #[test]
    fn rejects_noncanonical_or_missing_hashes_even_in_gaps() {
        let tracks = [track(1, 2, Granted)];
        for bad in [
            ABC.to_ascii_uppercase(),
            "0".repeat(64),
            "f".repeat(63),
            "a".repeat(65),
            "g".repeat(64),
            "a".repeat(63) + "\n",
            "a".repeat(61) + "\u{202e}",
            "a".repeat(61) + "\u{2028}",
            "a".repeat(61) + "\u{2029}",
        ] {
            let mut rows = [row(1, 0), row(1, 1)];
            rows[1].segment.sha256 = bad;
            let mut current = review(&tracks, &rows);
            current.consent_gaps = from_ref(&(110..120));
            assert_eq!(rejected(current, 6), Some(InvalidDigest));
        }
    }

    #[test]
    fn checks_size_and_cumulative_cap_across_tracks_without_wrapping() {
        let tracks = [track(1, 1, Granted), track(2, 1, Granted)];
        let mut rows = [row(1, 0), row(2, 0)];
        assert_eq!(rejected(review(&tracks, &rows), 5), Some(ByteCapExceeded));
        rows[1].bytes = u64::MAX;
        assert_eq!(
            rejected(review(&tracks, &rows), u64::MAX),
            Some(ByteCapExceeded)
        );
        rows[1].bytes = 0;
        assert_eq!(rejected(review(&tracks, &rows), 6), Some(InvalidSize));
    }

    #[test]
    fn no_partial_manifest_on_missing_changed_or_truncated_content() {
        let tracks = [track(1, 2, Granted)];
        let rows = [row(1, 0), row(1, 1)];
        let digest = Digest::from_hex(ABC).unwrap();
        for last in [
            None,
            Some((3, Digest([1; 32]))),
            Some((2, digest)),
            Some((4, digest)),
        ] {
            let result = build_export_bundle(
                scope(),
                6,
                |_| Some(review(&tracks, &rows)),
                |key, _| {
                    if key.sequence == 7 {
                        Some((3, digest))
                    } else {
                        last
                    }
                },
            );
            assert_eq!(result.err(), Some(UnverifiedContent));
        }
    }
}
