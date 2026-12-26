//! Event-driven slide playback for one immutable presentation revision.
//! Timestamps are integer microseconds on the recording's presentation clock.
//! The caller verifies the source and rendered bytes before supplying their
//! SHA-256 digests. Planning only checks the consistency of those bindings.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ops::Range;

/// Applies before coalescing, including repeated reports of a static slide.
pub const MAX_SLIDE_EVENTS: usize = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlideAsset {
    /// Stable presentation slide ID, independent of playback order.
    pub slide_id: u32,
    pub slide_sha256: [u8; 32],
    /// Content address of the rendered still, reusable across visits.
    pub asset_sha256: [u8; 32],
}

/// Show the asset at `pts_us` and hold it until `end_pts_us` (exclusive).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlideEvent {
    pub pts_us: u64,
    pub end_pts_us: u64,
    pub slide: SlideAsset,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    InvalidWindow,
    EmptyEvents,
    TooManyEvents,
    InvalidInterval { index: usize },
    OutsideWindow { index: usize },
    Gap { start_us: u64, end_us: u64 },
    Overlap { index: usize },
    InvalidSlideId { index: usize },
    MissingSlideDigest { index: usize },
    MissingAssetDigest { index: usize },
    ConflictingBinding { index: usize },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlideOverlayPlan {
    keyframes: Vec<SlideEvent>,
}

impl SlideOverlayPlan {
    /// Emit one still per change. Static holds require no video samples.
    pub fn keyframes(&self) -> &[SlideEvent] {
        &self.keyframes
    }

    /// Seek directly to the slide visible at a recording frame's PTS.
    /// Frames outside the presentation window have no overlay.
    pub fn slide_at(&self, pts_us: u64) -> Option<&SlideAsset> {
        let index = self.keyframes.partition_point(|k| k.end_pts_us <= pts_us);
        let frame = self.keyframes.get(index)?;
        (frame.pts_us <= pts_us).then_some(&frame.slide)
    }
}

/// Validate exact coverage of the half-open overlay window in supplied order.
/// The window may start partway through a recording. Each slide ID must keep
/// the same source and rendered digests even after navigating away and back.
pub fn plan_slide_overlay(
    window_us: Range<u64>,
    events: &[SlideEvent],
) -> Result<SlideOverlayPlan, PlanError> {
    if window_us.is_empty() {
        return Err(PlanError::InvalidWindow);
    }
    if events.is_empty() {
        return Err(PlanError::EmptyEvents);
    }
    if events.len() > MAX_SLIDE_EVENTS {
        return Err(PlanError::TooManyEvents);
    }

    let mut bindings = BTreeMap::new();
    let mut keyframes: Vec<SlideEvent> = Vec::new();
    let mut cursor = window_us.start;
    for (index, event) in events.iter().enumerate() {
        if event.pts_us >= event.end_pts_us {
            return Err(PlanError::InvalidInterval { index });
        }
        if event.pts_us < window_us.start || event.end_pts_us > window_us.end {
            return Err(PlanError::OutsideWindow { index });
        }
        if event.pts_us < cursor {
            return Err(PlanError::Overlap { index });
        }
        if event.pts_us > cursor {
            return Err(PlanError::Gap {
                start_us: cursor,
                end_us: event.pts_us,
            });
        }

        let slide = event.slide;
        if slide.slide_id == 0 {
            return Err(PlanError::InvalidSlideId { index });
        }
        if slide.slide_sha256 == [0; 32] {
            return Err(PlanError::MissingSlideDigest { index });
        }
        if slide.asset_sha256 == [0; 32] {
            return Err(PlanError::MissingAssetDigest { index });
        }
        if *bindings.entry(slide.slide_id).or_insert(slide) != slide {
            return Err(PlanError::ConflictingBinding { index });
        }

        cursor = event.end_pts_us;
        match keyframes.last_mut() {
            Some(last) if last.slide == slide => last.end_pts_us = cursor,
            _ => keyframes.push(*event),
        }
    }
    if cursor < window_us.end {
        return Err(PlanError::Gap {
            start_us: cursor,
            end_us: window_us.end,
        });
    }
    Ok(SlideOverlayPlan { keyframes })
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: SlideAsset = SlideAsset {
        slide_id: 256,
        slide_sha256: [1; 32],
        asset_sha256: [2; 32],
    };
    const B: SlideAsset = SlideAsset {
        slide_id: 257,
        slide_sha256: [3; 32],
        asset_sha256: [4; 32],
    };

    fn event(pts_us: u64, end_pts_us: u64, slide: SlideAsset) -> SlideEvent {
        SlideEvent {
            pts_us,
            end_pts_us,
            slide,
        }
    }

    #[test]
    fn coalesces_holds_but_keeps_revisits_and_exact_seek_boundaries() -> Result<(), PlanError> {
        let events = [
            event(10, 15, A),
            event(15, 20, A),
            event(20, 30, B),
            event(30, 40, A),
        ];
        let plan = plan_slide_overlay(10..40, &events)?;
        let expected = [event(10, 20, A), event(20, 30, B), event(30, 40, A)];
        assert_eq!(plan.keyframes(), expected);
        assert_eq!(plan_slide_overlay(10..40, &events)?, plan);
        assert_eq!(plan_slide_overlay(10..40, &expected)?, plan);
        assert_eq!(plan.slide_at(9), None);
        assert_eq!(plan.slide_at(10), Some(&A));
        assert_eq!(plan.slide_at(19), Some(&A));
        assert_eq!(plan.slide_at(20), Some(&B));
        assert_eq!(plan.slide_at(30), Some(&A));
        assert_eq!(plan.slide_at(40), None);
        Ok(())
    }

    #[test]
    fn static_hold_has_constant_size_even_at_clock_limit() -> Result<(), PlanError> {
        let events = [event(0, 1, A), event(1, u64::MAX, A)];
        let plan = plan_slide_overlay(0..u64::MAX, &events)?;
        assert_eq!(plan.keyframes(), [event(0, u64::MAX, A)]);
        assert_eq!(plan.slide_at(u64::MAX - 1), Some(&A));
        assert_eq!(plan.slide_at(u64::MAX), None);
        Ok(())
    }

    #[test]
    fn rejects_empty_or_out_of_bounds_intervals() {
        assert_eq!(plan_slide_overlay(1..1, &[]), Err(PlanError::InvalidWindow));
        assert_eq!(plan_slide_overlay(1..3, &[]), Err(PlanError::EmptyEvents));
        for bad in [event(1, 1, A), event(2, 1, A)] {
            assert_eq!(
                plan_slide_overlay(1..3, &[bad]),
                Err(PlanError::InvalidInterval { index: 0 })
            );
        }
        for bad in [event(0, 3, A), event(1, 4, A)] {
            assert_eq!(
                plan_slide_overlay(1..3, &[bad]),
                Err(PlanError::OutsideWindow { index: 0 })
            );
        }
    }

    #[test]
    fn reports_leading_internal_and_trailing_gaps_even_for_static_slides() {
        for (events, start_us, end_us) in [
            (vec![event(1, 4, A)], 0, 1),
            (vec![event(0, 1, A), event(2, 4, A)], 1, 2),
            (vec![event(0, 3, A)], 3, 4),
        ] {
            assert_eq!(
                plan_slide_overlay(0..4, &events),
                Err(PlanError::Gap { start_us, end_us })
            );
        }
    }

    #[test]
    fn rejects_overlaps_duplicate_timestamps_and_regressions_before_merging() {
        for start in [3, 2, 1] {
            let events = [event(0, 2, A), event(2, 4, A), event(start, 5, A)];
            assert_eq!(
                plan_slide_overlay(0..5, &events),
                Err(PlanError::Overlap { index: 2 })
            );
        }
    }

    #[test]
    fn requires_slide_identity_and_both_digests() {
        let check = |slide| plan_slide_overlay(0..1, &[event(0, 1, slide)]);
        assert_eq!(
            check(SlideAsset { slide_id: 0, ..A }),
            Err(PlanError::InvalidSlideId { index: 0 })
        );
        assert_eq!(
            check(SlideAsset {
                slide_sha256: [0; 32],
                ..A
            }),
            Err(PlanError::MissingSlideDigest { index: 0 })
        );
        assert_eq!(
            check(SlideAsset {
                asset_sha256: [0; 32],
                ..A
            }),
            Err(PlanError::MissingAssetDigest { index: 0 })
        );
    }

    #[test]
    fn refuses_rebinding_either_digest_on_revisit() {
        for changed in [
            SlideAsset {
                slide_sha256: B.slide_sha256,
                ..A
            },
            SlideAsset {
                asset_sha256: B.asset_sha256,
                ..A
            },
        ] {
            let events = [event(0, 1, A), event(1, 2, B), event(2, 3, changed)];
            assert_eq!(
                plan_slide_overlay(0..3, &events),
                Err(PlanError::ConflictingBinding { index: 2 })
            );
        }
    }

    #[test]
    fn bounds_input_count_before_coalescing() -> Result<(), PlanError> {
        let end = MAX_SLIDE_EVENTS as u64;
        let mut events: Vec<_> = (0..end).map(|t| event(t, t + 1, A)).collect();
        let plan = plan_slide_overlay(0..end, &events)?;
        assert_eq!(plan.keyframes(), [event(0, end, A)]);
        events.push(event(end, end + 1, A));
        assert_eq!(
            plan_slide_overlay(0..end + 1, &events),
            Err(PlanError::TooManyEvents)
        );
        Ok(())
    }
}
