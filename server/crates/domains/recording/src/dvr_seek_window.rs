//! Live DVR navigation for one participant and recording. Keep one evaluator
//! across seeks. Each call reads the current grant, published media bounds and
//! complete redactions together. Hold that fence through delivery and recheck
//! on changes. A seek decision alone grants no access to media or preroll.
#![forbid(unsafe_code)]

use crate::hls_segment_manifest::{ManifestFence, MAX_SEGMENTS, MAX_TOTAL_DURATION_US};
use crate::transcript_retention_plan::{Consent, LegalHold, Participant};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::RecordingId,
};
use std::ops::Range;

pub const MAX_CONSENT_GAPS: usize = MAX_SEGMENTS;

/// Trusted facts for the authenticated participant and this exact rendition.
pub struct PlaybackSnapshot<'a> {
    pub tenant_id: i64,
    pub fence: ManifestFence,
    pub participant: Participant,
    /// Half-open absolute PTS range, ending just after the last published
    /// microsecond. The live edge is the last microsecond in this range.
    pub window_us: Range<u64>,
    /// Ordered, disjoint, half-open absolute PTS ranges clipped to the window.
    /// Include all unavailable media, including any whole fragments removed.
    pub consent_gaps: &'a [Range<u64>],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeekTarget {
    PtsUs(u64),
    /// Zero selects the live edge, even if that will be denied by a gap.
    BehindLiveUs(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeekDecision {
    pub pts_us: u64,
    pub edge_offset_us: u64,
    /// Exclusive. Stop before the next redaction or the end of published media.
    pub play_until_pts_us: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeekError {
    Unauthorized,
    InvalidWindow,
    WindowRegression,
    TooManyGaps,
    InvalidGap,
    RedactionRegression,
    OutsideWindow,
    ConsentGap,
}

pub struct DvrSeekWindow {
    tenant_id: i64,
    recording: RecordingId,
    authority: AuthorityKey,
    window_us: Range<u64>,
    gaps: Vec<Range<u64>>,
}

impl DvrSeekWindow {
    /// Bind to the expected playback scope. Authorization is required on every seek.
    pub fn new(
        tenant_id: i64,
        recording: RecordingId,
        authority: AuthorityKey,
    ) -> Result<Self, SeekError> {
        if tenant_id <= 0
            || !matches!(authority.scope, ResourceScope::Meeting(_))
            || !(1..=i64::MAX as u64).contains(&authority.generation.0)
        {
            return Err(SeekError::Unauthorized);
        }
        Ok(Self {
            tenant_id,
            recording,
            authority,
            window_us: 0..0,
            gaps: Vec::new(),
        })
    }

    /// The callback must check current DVR access and return None on denial
    /// or incomplete evidence. Never derive these facts from the seek request.
    /// A valid snapshot advances the window even when the target is refused.
    pub fn evaluate<'a>(
        &mut self,
        target: SeekTarget,
        authorize: impl FnOnce(RecordingId) -> Option<PlaybackSnapshot<'a>>,
    ) -> Result<SeekDecision, SeekError> {
        let current = authorize(self.recording).ok_or(SeekError::Unauthorized)?;
        if current.tenant_id != self.tenant_id
            || current.fence.recording != self.recording
            || self
                .authority
                .check_current(current.fence.authority)
                .is_err()
            || current.participant.actor != self.authority.actor
        {
            return Err(SeekError::Unauthorized);
        }

        // Keep valid withdrawals across denials without disclosing timeline errors.
        let advance = self.advance(current.window_us, current.consent_gaps);
        if current.fence.hold != LegalHold::Clear
            || !current.participant.may_view
            || current.participant.consent != Consent::Granted
        {
            return Err(SeekError::Unauthorized);
        }

        advance?;
        let live_edge_pts_us = self
            .window_us
            .end
            .checked_sub(1)
            .ok_or(SeekError::InvalidWindow)?;
        let pts_us = match target {
            SeekTarget::PtsUs(pts) => pts,
            SeekTarget::BehindLiveUs(offset) => live_edge_pts_us
                .checked_sub(offset)
                .ok_or(SeekError::OutsideWindow)?,
        };
        if !self.window_us.contains(&pts_us) {
            return Err(SeekError::OutsideWindow);
        }
        let next = self.gaps.partition_point(|gap| gap.end <= pts_us);
        let play_until_pts_us = match self.gaps.get(next) {
            Some(gap) if gap.contains(&pts_us) => return Err(SeekError::ConsentGap),
            Some(gap) => gap.start,
            None => self.window_us.end,
        };
        Ok(SeekDecision {
            pts_us,
            edge_offset_us: live_edge_pts_us
                .checked_sub(pts_us)
                .ok_or(SeekError::OutsideWindow)?,
            play_until_pts_us,
        })
    }

    fn advance(&mut self, window: Range<u64>, gaps: &[Range<u64>]) -> Result<(), SeekError> {
        let duration = window
            .end
            .checked_sub(window.start)
            .ok_or(SeekError::InvalidWindow)?;
        if !(1..=MAX_TOTAL_DURATION_US).contains(&duration) {
            return Err(SeekError::InvalidWindow);
        }
        if window.start < self.window_us.start || window.end < self.window_us.end {
            return Err(SeekError::WindowRegression);
        }
        if gaps.len() > MAX_CONSENT_GAPS {
            return Err(SeekError::TooManyGaps);
        }
        let mut cursor = window.start;
        for gap in gaps {
            if gap.is_empty() || gap.start < cursor || gap.end > window.end {
                return Err(SeekError::InvalidGap);
            }
            cursor = gap.end;
        }
        if self.gaps != gaps {
            self.check_redactions(window.start, gaps)?;
            self.gaps.clear();
            self.gaps.extend_from_slice(gaps);
        }
        self.window_us = window;
        Ok(())
    }

    // A stale snapshot must not reopen withdrawn media. Check coverage in
    // one forward pass, allowing gaps to split, merge or age out of the window.
    fn check_redactions(&self, start: u64, gaps: &[Range<u64>]) -> Result<(), SeekError> {
        let mut incoming = gaps.iter().peekable();
        for old in &self.gaps {
            let mut cursor = old.start.max(start);
            while cursor < old.end {
                let gap = incoming.peek().ok_or(SeekError::RedactionRegression)?;
                if gap.start > cursor {
                    return Err(SeekError::RedactionRegression);
                }
                if gap.end >= old.end {
                    break;
                }
                cursor = cursor.max(gap.end);
                incoming.next();
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{ActorId, Generation, MeetingId};
    use std::slice::from_ref;
    use SeekTarget::{BehindLiveUs, PtsUs};

    fn snapshot<'a>(window_us: Range<u64>, consent_gaps: &'a [Range<u64>]) -> PlaybackSnapshot<'a> {
        let actor = ActorId::new(2).unwrap();
        PlaybackSnapshot {
            tenant_id: 1,
            fence: ManifestFence {
                recording: RecordingId::new(3).unwrap(),
                authority: AuthorityKey {
                    actor,
                    scope: ResourceScope::Meeting(MeetingId::new(4).unwrap()),
                    generation: Generation(5),
                },
                hold: LegalHold::Clear,
            },
            participant: Participant {
                actor,
                consent: Consent::Granted,
                may_view: true,
            },
            window_us,
            consent_gaps,
        }
    }

    fn evaluator() -> DvrSeekWindow {
        let s = snapshot(0..1, &[]);
        DvrSeekWindow::new(s.tenant_id, s.fence.recording, s.fence.authority).unwrap()
    }

    #[test]
    fn absolute_and_relative_seeks_share_half_open_bounds() -> Result<(), SeekError> {
        let mut dvr = evaluator();
        let mut seek = |target| dvr.evaluate(target, |_| Some(snapshot(90..101, &[])));
        for (pts_us, edge_offset_us) in [(90, 10), (94, 6), (100, 0)] {
            let expected = SeekDecision {
                pts_us,
                edge_offset_us,
                play_until_pts_us: 101,
            };
            assert_eq!(seek(PtsUs(pts_us))?, expected);
            assert_eq!(seek(BehindLiveUs(edge_offset_us))?, expected);
        }
        for target in [
            PtsUs(89),
            PtsUs(101),
            BehindLiveUs(11),
            BehindLiveUs(u64::MAX),
        ] {
            assert_eq!(seek(target), Err(SeekError::OutsideWindow));
        }
        Ok(())
    }

    #[test]
    fn advances_both_bounds_independently_even_on_a_missed_seek() -> Result<(), SeekError> {
        let mut dvr = evaluator();
        let mut seek = |window, target| dvr.evaluate(target, |_| Some(snapshot(window, &[])));
        assert_eq!(seek(10..20, BehindLiveUs(0))?.pts_us, 19);
        assert_eq!(seek(10..30, BehindLiveUs(0))?.pts_us, 29);
        assert_eq!(seek(20..30, PtsUs(19)), Err(SeekError::OutsideWindow));
        for stale in [19..31, 21..29, 10..20] {
            assert_eq!(
                seek(stale, BehindLiveUs(0)),
                Err(SeekError::WindowRegression)
            );
        }
        assert_eq!(seek(20..30, PtsUs(20))?.edge_offset_us, 9);
        assert_eq!(seek(40..41, BehindLiveUs(0))?.pts_us, 40);
        Ok(())
    }

    #[test]
    fn stops_at_gaps_and_never_redirects_a_redacted_seek() {
        let mut dvr = evaluator();
        let gaps = [10..12, 14..16, 16..18, 19..20];
        let mut seek = |target| dvr.evaluate(target, |_| Some(snapshot(10..20, &gaps)));
        for pts in 10..20 {
            let expected = match pts {
                12 | 13 => Ok(14),
                18 => Ok(19),
                _ => Err(SeekError::ConsentGap),
            };
            for target in [PtsUs(pts), BehindLiveUs(19 - pts)] {
                assert_eq!(seek(target).map(|d| d.play_until_pts_us), expected);
            }
        }
    }

    #[test]
    fn withdrawal_applies_immediately_even_when_the_window_is_unchanged() -> Result<(), SeekError> {
        let mut dvr = evaluator();
        let mut seek =
            |gaps: &[Range<u64>]| dvr.evaluate(BehindLiveUs(0), |_| Some(snapshot(10..20, gaps)));
        assert_eq!(seek(&[])?.pts_us, 19);
        assert_eq!(seek(from_ref(&(10..20))), Err(SeekError::ConsentGap));
        assert_eq!(seek(&[]), Err(SeekError::RedactionRegression));
        Ok(())
    }

    #[test]
    fn hold_release_cannot_reopen_media_withdrawn_during_the_hold() {
        let mut dvr = evaluator();
        let gap = 12..14;
        let mut held = snapshot(10..20, from_ref(&gap));
        held.fence.hold = LegalHold::Active;
        assert_eq!(
            dvr.evaluate(PtsUs(12), |_| Some(held)),
            Err(SeekError::Unauthorized)
        );
        assert_eq!(
            dvr.evaluate(PtsUs(12), |_| Some(snapshot(10..20, &[]))),
            Err(SeekError::RedactionRegression)
        );
        let released = |_| Some(snapshot(10..20, from_ref(&gap)));
        assert_eq!(
            dvr.evaluate(PtsUs(12), released),
            Err(SeekError::ConsentGap)
        );
        assert!(dvr.evaluate(PtsUs(14), released).is_ok());
    }

    #[test]
    fn retained_redactions_may_split_merge_and_expire_but_never_reopen() -> Result<(), SeekError> {
        let mut dvr = evaluator();
        let mut seek = |window, gaps: &[Range<u64>], pts| {
            dvr.evaluate(PtsUs(pts), |_| Some(snapshot(window, gaps)))
        };
        assert_eq!(seek(0..20, &[3..8, 10..15], 3), Err(SeekError::ConsentGap));
        for incomplete in [&[][..], &[4..6, 7..15], &[4..8, 10..14], &[4..8, 11..15]] {
            assert_eq!(
                seek(4..21, incomplete, 16),
                Err(SeekError::RedactionRegression)
            );
        }
        assert_eq!(seek(4..20, &[4..5, 5..8, 10..15], 8)?.play_until_pts_us, 10);
        assert_eq!(
            seek(5..21, from_ref(&(5..16)), 8),
            Err(SeekError::ConsentGap)
        );
        assert_eq!(seek(16..22, &[], 16)?.play_until_pts_us, 22);
        Ok(())
    }

    #[test]
    fn validates_the_entire_snapshot_before_replacing_state() -> Result<(), SeekError> {
        let mut dvr = evaluator();
        let mut seek =
            |window, gaps: &[Range<u64>]| dvr.evaluate(PtsUs(11), |_| Some(snapshot(window, gaps)));
        let original = [12..14, 16..18];
        assert_eq!(seek(10..20, &original)?.play_until_pts_us, 12);
        for malformed in [
            [10..12, 14..18],
            [12..14, 16..22],
            [12..14, 16..16],
            [12..14, 13..18],
            [16..18, 12..14],
        ] {
            assert_eq!(seek(11..21, &malformed), Err(SeekError::InvalidGap));
        }
        let backwards = Range { start: 18, end: 16 };
        assert_eq!(
            seek(11..21, from_ref(&backwards)),
            Err(SeekError::InvalidGap)
        );
        assert_eq!(seek(10..20, &[]), Err(SeekError::RedactionRegression));
        assert_eq!(seek(10..20, &original)?.play_until_pts_us, 12);
        Ok(())
    }

    #[test]
    fn rejects_empty_reversed_and_overlong_windows_without_wrapping() -> Result<(), SeekError> {
        let mut dvr = evaluator();
        let mut seek = |window, target| dvr.evaluate(target, |_| Some(snapshot(window, &[])));
        for window in [
            0..0,
            Range {
                start: u64::MAX,
                end: 1,
            },
            0..MAX_TOTAL_DURATION_US + 1,
        ] {
            assert_eq!(seek(window, BehindLiveUs(0)), Err(SeekError::InvalidWindow));
        }
        assert_eq!(seek(0..1, BehindLiveUs(1)), Err(SeekError::OutsideWindow));
        assert_eq!(
            seek(0..MAX_TOTAL_DURATION_US, PtsUs(0))?.edge_offset_us,
            MAX_TOTAL_DURATION_US - 1
        );
        let last = u64::MAX - 1..u64::MAX;
        assert_eq!(
            seek(last.clone(), PtsUs(u64::MAX)),
            Err(SeekError::OutsideWindow)
        );
        assert_eq!(
            seek(last, BehindLiveUs(0))?,
            SeekDecision {
                pts_us: u64::MAX - 1,
                edge_offset_us: 0,
                play_until_pts_us: u64::MAX
            }
        );
        Ok(())
    }

    #[test]
    fn caps_gaps_before_processing() -> Result<(), SeekError> {
        let mut dvr = evaluator();
        let end = MAX_CONSENT_GAPS as u64;
        let mut gaps: Vec<_> = (0..end).map(|pts| pts..pts + 1).collect();
        let mut seek =
            |input: &[Range<u64>]| dvr.evaluate(PtsUs(end), |_| Some(snapshot(0..end + 1, input)));
        assert_eq!(seek(&gaps)?.pts_us, end);
        gaps.push(0..0);
        assert_eq!(seek(&gaps), Err(SeekError::TooManyGaps));
        Ok(())
    }

    #[test]
    fn rejects_invalid_tenant_scope_or_generation() {
        let f = snapshot(0..1, &[]).fence;
        let denied = |tenant, authority| {
            assert_eq!(
                DvrSeekWindow::new(tenant, f.recording, authority).err(),
                Some(SeekError::Unauthorized)
            );
        };
        denied(0, f.authority);
        denied(-1, f.authority);
        denied(
            1,
            AuthorityKey {
                scope: ResourceScope::User(f.authority.actor),
                ..f.authority
            },
        );
        for generation in [0, i64::MAX as u64 + 1, u64::MAX] {
            denied(
                1,
                AuthorityKey {
                    generation: Generation(generation),
                    ..f.authority
                },
            );
        }
    }

    #[test]
    fn reauthorizes_before_disclosing_timeline_errors() -> Result<(), SeekError> {
        let mut dvr = evaluator();
        dvr.evaluate(PtsUs(0), |recording| {
            let current = snapshot(0..10, &[]);
            assert_eq!(recording, current.fence.recording);
            Some(current)
        })?;
        assert_eq!(
            dvr.evaluate(PtsUs(0), |_| None),
            Err(SeekError::Unauthorized)
        );
        let mut deny = |change: fn(&mut PlaybackSnapshot<'_>)| {
            let mut current = snapshot(0..0, &[]);
            change(&mut current);
            assert_eq!(
                dvr.evaluate(PtsUs(0), |_| Some(current)),
                Err(SeekError::Unauthorized)
            );
        };
        deny(|s| s.tenant_id = 9);
        deny(|s| s.fence.recording = RecordingId::new(9).unwrap());
        deny(|s| s.fence.authority.actor = ActorId::new(9).unwrap());
        deny(|s| s.fence.authority.scope = ResourceScope::Meeting(MeetingId::new(9).unwrap()));
        deny(|s| s.fence.authority.generation = Generation(6));
        deny(|s| s.fence.hold = LegalHold::Unknown);
        deny(|s| s.fence.hold = LegalHold::Active);
        deny(|s| s.participant.actor = ActorId::new(9).unwrap());
        deny(|s| s.participant.may_view = false);
        deny(|s| s.participant.consent = Consent::Unknown);
        deny(|s| s.participant.consent = Consent::Withdrawn);
        Ok(())
    }
}
