//! Plan one destructive trim on the original recording clock. Supply current
//! edit, hold, consent and clip counts together under the writer's lock. Keep
//! that lock through committing all output clips and updating the count.
//! This guard performs no media I/O and grants no playback rights.
#![forbid(unsafe_code)]

pub use crate::chapter_marker_guard::EditScope;
use crate::hls_segment_manifest::{MAX_SEGMENTS, MAX_TOTAL_DURATION_US};
use crate::transcript_retention_plan::{Consent, LegalHold};

pub const MIN_CLIP_MS: i64 = 1_000;
pub const MAX_CLIPS_PER_RECORDING: usize = 256;
pub const MAX_CONSENT_SPANS: usize = MAX_SEGMENTS;
const MAX_DURATION_MS: i64 = (MAX_TOTAL_DURATION_US / 1_000) as i64;

/// Half-open offsets in milliseconds. The end may equal the recording duration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClipSpan {
    pub start_ms: i64,
    pub end_ms: i64,
}

impl ClipSpan {
    fn within(self, duration_ms: i64) -> bool {
        self.start_ms >= 0 && self.start_ms < self.end_ms && self.end_ms <= duration_ms
    }

    fn check_minimum(self) -> Result<(), TrimError> {
        match self.end_ms.checked_sub(self.start_ms) {
            Some(MIN_CLIP_MS..) => Ok(()),
            _ => Err(TrimError::TooShort),
        }
    }
}

#[derive(Clone, Copy)]
pub struct ConsentSpan {
    pub span: ClipSpan,
    pub consent: Consent,
}

/// Trusted facts for this exact editor and recording. Include clips already
/// reserved by other edits in the count. Only grant windows where every
/// required participant consented, and include every withdrawal.
#[derive(Clone, Copy)]
pub struct TrimAccess<'a> {
    pub scope: EditScope,
    pub may_edit: bool,
    pub hold: LegalHold,
    pub duration_ms: i64,
    pub existing_clips: usize,
    pub max_clips: usize,
    pub consent: &'a [ConsentSpan],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrimError {
    Unauthorized,
    HoldNotClear,
    InvalidDuration,
    InvalidClipLimit,
    InvalidRange,
    TooShort,
    TooManyConsentSpans,
    InvalidConsentSpan,
    UnknownConsent,
    NoConsent,
    ClipLimit,
    AllocationFailed,
}

/// Intersect with the union of grants, subtracting withdrawals regardless of
/// input order. Return every contiguous permitted clip in playback order.
/// Reject the entire edit if any resulting clip is too short or over budget.
pub fn plan_clip_trim(
    scope: EditScope,
    access: TrimAccess<'_>,
    requested: ClipSpan,
) -> Result<Vec<ClipSpan>, TrimError> {
    if scope.tenant_id <= 0 || access.scope != scope || !access.may_edit {
        return Err(TrimError::Unauthorized);
    }
    if access.hold != LegalHold::Clear {
        return Err(TrimError::HoldNotClear);
    }
    if !(1..=MAX_DURATION_MS).contains(&access.duration_ms) {
        return Err(TrimError::InvalidDuration);
    }
    if !(1..=MAX_CLIPS_PER_RECORDING).contains(&access.max_clips) {
        return Err(TrimError::InvalidClipLimit);
    }
    let remaining = access
        .max_clips
        .checked_sub(access.existing_clips)
        .filter(|&count| count > 0)
        .ok_or(TrimError::ClipLimit)?;
    if !requested.within(access.duration_ms) {
        return Err(TrimError::InvalidRange);
    }
    requested.check_minimum()?;
    if access.consent.len() > MAX_CONSENT_SPANS {
        return Err(TrimError::TooManyConsentSpans);
    }

    let mut grants = Vec::new();
    let mut withdrawals = Vec::new();
    for &ConsentSpan { span, consent } in access.consent {
        if !span.within(access.duration_ms) {
            return Err(TrimError::InvalidConsentSpan);
        }
        let windows = match consent {
            Consent::Granted => &mut grants,
            Consent::Withdrawn => &mut withdrawals,
            Consent::Unknown => return Err(TrimError::UnknownConsent),
        };
        let start_ms = requested.start_ms.max(span.start_ms);
        let end_ms = requested.end_ms.min(span.end_ms);
        if start_ms < end_ms {
            windows
                .try_reserve(1)
                .map_err(|_| TrimError::AllocationFailed)?;
            windows.push(ClipSpan { start_ms, end_ms });
        }
    }
    merge_windows(&mut grants);
    merge_windows(&mut withdrawals);
    subtract_withdrawals(grants, withdrawals, remaining)
}

fn merge_windows(windows: &mut Vec<ClipSpan>) {
    windows.sort_unstable_by_key(|span| span.start_ms);
    windows.dedup_by(|next, previous| {
        if next.start_ms > previous.end_ms {
            return false;
        }
        previous.end_ms = previous.end_ms.max(next.end_ms);
        true
    });
}

fn subtract_withdrawals(
    grants: Vec<ClipSpan>,
    withdrawals: Vec<ClipSpan>,
    remaining: usize,
) -> Result<Vec<ClipSpan>, TrimError> {
    let mut clips = Vec::new();
    clips
        .try_reserve_exact(remaining)
        .map_err(|_| TrimError::AllocationFailed)?;
    let mut emit = |start_ms, end_ms| {
        let clip = ClipSpan { start_ms, end_ms };
        clip.check_minimum()?;
        if clips.len() >= remaining {
            return Err(TrimError::ClipLimit);
        }
        clips.push(clip);
        Ok(())
    };
    let mut gaps = withdrawals.into_iter().peekable();
    for grant in grants {
        let mut cursor = grant.start_ms;
        while let Some(gap) = gaps.peek() {
            if gap.start_ms >= grant.end_ms {
                break;
            }
            if cursor < gap.start_ms {
                emit(cursor, gap.start_ms)?;
            }
            cursor = cursor.max(gap.end_ms);
            // A single withdrawal can cover several disjoint grants.
            if cursor >= grant.end_ms {
                break;
            }
            gaps.next();
        }
        if cursor < grant.end_ms {
            emit(cursor, grant.end_ms)?;
        }
    }
    if clips.is_empty() {
        return Err(TrimError::NoConsent);
    }
    Ok(clips)
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{ActorId, RecordingId};
    use Consent::{Granted, Unknown, Withdrawn};

    const fn span(start_ms: i64, end_ms: i64) -> ClipSpan {
        ClipSpan { start_ms, end_ms }
    }

    const fn window(start_ms: i64, end_ms: i64, consent: Consent) -> ConsentSpan {
        ConsentSpan {
            span: span(start_ms, end_ms),
            consent,
        }
    }

    const WHOLE: ClipSpan = span(0, 10_000);
    const FULL_GRANT: ConsentSpan = window(0, 10_000, Granted);

    fn access(consent: &[ConsentSpan]) -> TrimAccess<'_> {
        TrimAccess {
            scope: EditScope {
                tenant_id: 1,
                recording_id: RecordingId::new(2).unwrap(),
                actor: ActorId::new(3).unwrap(),
            },
            may_edit: true,
            hold: LegalHold::Clear,
            duration_ms: WHOLE.end_ms,
            existing_clips: 0,
            max_clips: MAX_CLIPS_PER_RECORDING,
            consent,
        }
    }

    fn plan(access: TrimAccess<'_>, request: ClipSpan) -> Result<Vec<ClipSpan>, TrimError> {
        plan_clip_trim(access.scope, access, request)
    }

    #[test]
    fn requires_current_grant_for_exact_tenant_recording_and_actor() {
        let grant = access(&[FULL_GRANT]);
        let scope = grant.scope;
        let denied = Err(TrimError::Unauthorized);
        for other in [
            EditScope {
                tenant_id: 4,
                ..scope
            },
            EditScope {
                recording_id: RecordingId::new(4).unwrap(),
                ..scope
            },
            EditScope {
                actor: ActorId::new(4).unwrap(),
                ..scope
            },
        ] {
            assert_eq!(plan_clip_trim(other, grant, WHOLE), denied);
        }
        for tenant_id in [i64::MIN, -1, 0] {
            let scope = EditScope { tenant_id, ..scope };
            assert_eq!(plan(TrimAccess { scope, ..grant }, WHOLE), denied);
        }
        let revoked = TrimAccess {
            may_edit: false,
            ..grant
        };
        assert_eq!(plan(revoked, WHOLE), denied);
        assert_eq!(plan(revoked, span(-1, 0)), denied);
    }

    #[test]
    fn destructive_edits_require_clear_hold_even_with_full_consent() {
        for hold in [LegalHold::Active, LegalHold::Unknown] {
            let held = TrimAccess {
                hold,
                ..access(&[FULL_GRANT])
            };
            assert_eq!(plan(held, span(500, 2_000)), Err(TrimError::HoldNotClear));
        }
    }

    #[test]
    fn validates_recording_and_request_before_intersection() {
        let grant = access(&[FULL_GRANT]);
        for duration_ms in [i64::MIN, -1, 0, MAX_DURATION_MS + 1, i64::MAX] {
            let invalid = TrimAccess {
                duration_ms,
                ..grant
            };
            assert_eq!(plan(invalid, WHOLE), Err(TrimError::InvalidDuration));
        }
        for invalid in [
            span(i64::MIN, i64::MAX),
            span(-1, 2_000),
            span(0, -1),
            span(1, 1),
            span(3_000, 1_000),
            span(0, 10_001),
            span(10_000, i64::MAX),
        ] {
            assert_eq!(plan(grant, invalid), Err(TrimError::InvalidRange));
        }
        assert_eq!(plan(grant, span(0, 999)), Err(TrimError::TooShort));
        for valid in [WHOLE, span(0, 1_000), span(9_000, 10_000)] {
            assert_eq!(plan(grant, valid), Ok(vec![valid]));
        }
    }

    #[test]
    fn merges_adjacent_grants_and_subtracts_overlapping_withdrawals_in_any_order() {
        let mut windows = [
            window(3_500, 5_000, Withdrawn),
            window(6_000, 9_000, Granted),
            window(0, 900, Granted),
            window(3_000, 4_000, Withdrawn),
            window(900, 7_000, Granted),
            window(3_500, 4_500, Granted),
            window(7_500, 10_000, Withdrawn),
        ];
        let expected = Ok(vec![span(500, 3_000), span(5_000, 7_500)]);
        assert_eq!(plan(access(&windows), span(500, 8_000)), expected);
        windows.reverse();
        assert_eq!(plan(access(&windows), span(500, 8_000)), expected);
    }

    #[test]
    fn a_withdrawal_can_cross_grants_and_uncovered_time_never_survives() {
        let windows = [
            window(0, 2_000, Granted),
            window(3_000, 4_000, Granted),
            window(5_000, 7_000, Granted),
            window(8_000, 10_000, Granted),
            window(1_000, 6_000, Withdrawn),
        ];
        assert_eq!(
            plan(access(&windows), span(0, 9_000)),
            Ok(vec![span(0, 1_000), span(6_000, 7_000), span(8_000, 9_000)])
        );
    }

    #[test]
    fn refuses_empty_intersections_and_subsecond_fragments_without_partial_output() {
        let denied = Err(TrimError::NoConsent);
        assert_eq!(plan(access(&[]), WHOLE), denied);
        assert_eq!(
            plan(access(&[window(0, 2_000, Granted)]), span(2_000, 4_000)),
            denied
        );
        let windows = [FULL_GRANT, window(1_000, 9_001, Withdrawn)];
        assert_eq!(plan(access(&windows), span(1_000, 9_001)), denied);
        assert_eq!(plan(access(&windows), WHOLE), Err(TrimError::TooShort));
        assert_eq!(
            plan(access(&windows), span(0, 1_000)),
            Ok(vec![span(0, 1_000)])
        );
    }

    #[test]
    fn checks_all_consent_evidence_including_outside_the_request() {
        let request = span(0, 1_000);
        for bad in [
            span(-1, 1),
            span(2_000, 2_000),
            span(4_000, 3_000),
            span(5_000, 10_001),
        ] {
            let windows = [
                FULL_GRANT,
                ConsentSpan {
                    span: bad,
                    consent: Withdrawn,
                },
            ];
            assert_eq!(
                plan(access(&windows), request),
                Err(TrimError::InvalidConsentSpan)
            );
        }
        let unknown = [FULL_GRANT, window(2_000, 3_000, Unknown)];
        assert_eq!(
            plan(access(&unknown), request),
            Err(TrimError::UnknownConsent)
        );
        let excessive = vec![FULL_GRANT; MAX_CONSENT_SPANS + 1];
        assert_eq!(
            plan(access(&excessive), request),
            Err(TrimError::TooManyConsentSpans)
        );
    }

    #[test]
    fn charges_each_split_to_existing_recording_count_and_rejects_invalid_limits() {
        let windows = [FULL_GRANT, window(1_000, 2_000, Withdrawn)];
        let grant = TrimAccess {
            existing_clips: 1,
            max_clips: 3,
            ..access(&windows)
        };
        assert_eq!(
            plan(grant, WHOLE),
            Ok(vec![span(0, 1_000), span(2_000, 10_000)])
        );
        for existing_clips in [2, 3, 4, usize::MAX] {
            let full = TrimAccess {
                existing_clips,
                ..grant
            };
            assert_eq!(plan(full, WHOLE), Err(TrimError::ClipLimit));
        }
        for max_clips in [0, MAX_CLIPS_PER_RECORDING + 1, usize::MAX] {
            let invalid = TrimAccess { max_clips, ..grant };
            assert_eq!(plan(invalid, WHOLE), Err(TrimError::InvalidClipLimit));
        }
    }

    #[test]
    fn even_one_millisecond_withdrawals_split_clips_at_the_hard_limit() {
        let mut windows = vec![window(0, MAX_DURATION_MS, Granted)];
        let mut end_ms = MIN_CLIP_MS;
        for _ in 1..MAX_CLIPS_PER_RECORDING {
            windows.push(window(end_ms, end_ms + 1, Withdrawn));
            end_ms += 1 + MIN_CLIP_MS;
        }
        let grant = TrimAccess {
            duration_ms: MAX_DURATION_MS,
            ..access(&windows)
        };
        let clips = plan(grant, span(0, end_ms)).unwrap();
        assert_eq!(clips.len(), MAX_CLIPS_PER_RECORDING);
        assert!(clips
            .iter()
            .all(|clip| clip.end_ms - clip.start_ms == MIN_CLIP_MS));

        windows.push(window(end_ms, end_ms + 1, Withdrawn));
        let over = TrimAccess {
            duration_ms: MAX_DURATION_MS,
            ..access(&windows)
        };
        assert_eq!(
            plan(over, span(0, MAX_DURATION_MS)),
            Err(TrimError::ClipLimit)
        );
    }
}
