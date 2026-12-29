//! Chapter navigation on the recording's microsecond clock. The caller supplies
//! the matching overlay and current consent for every chapter, including ones
//! to redact. Rebuild after consent changes. Navigation never grants playback
//! of the original recording (see the transcript retention plan).
#![forbid(unsafe_code)]

use crate::slide_overlay_plan::{SlideOverlayPlan, MAX_SLIDE_EVENTS};
use crate::transcript_retention_plan::Consent;
use std::collections::BTreeSet;

/// Match the overlay input budget, counting withdrawn markers before filtering.
pub const MAX_CHAPTER_MARKERS: usize = MAX_SLIDE_EVENTS;
/// Raw UTF-8, including any surrounding whitespace.
pub const MAX_TITLE_BYTES: usize = 256;

#[derive(Clone, Copy)]
pub struct ChapterMarker<'a> {
    /// Nonzero and unique across the entire recording, including redactions.
    pub marker_id: u64,
    pub start_pts_us: u64,
    /// Single-line plain text. Reject unsafe input and trim outer whitespace.
    pub title: &'a str,
    /// A slide jump must identify the slide visible at this exact start.
    pub slide_id: Option<u32>,
    /// Trusted effective consent for all contributors to this chapter.
    pub consent: Consent,
}

/// A visible chapter covers [start_pts_us, end_pts_us) on the original clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chapter<'a> {
    pub marker_id: u64,
    pub start_pts_us: u64,
    pub end_pts_us: u64,
    pub title: &'a str,
    pub slide_id: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexError {
    InvalidDuration,
    TooManyMarkers,
    OutsideRecording { index: usize },
    DuplicateTimestamp { index: usize },
    TimestampRegression { index: usize },
    InvalidMarkerId { index: usize },
    DuplicateMarkerId { index: usize },
    InvalidTitle { index: usize },
    SlideMismatch { index: usize },
    UnknownConsent { index: usize },
}

#[derive(Debug, PartialEq, Eq)]
pub struct ChapterMarkerIndex<'a> {
    chapters: Vec<Chapter<'a>>,
}

impl<'a> ChapterMarkerIndex<'a> {
    pub fn chapters(&self) -> &[Chapter<'a>] {
        &self.chapters
    }

    /// Binary search skips expired chapters. A leading gap, a withdrawn
    /// chapter and the exclusive recording end all have no active marker.
    pub fn marker_at(&self, pts_us: u64) -> Option<&Chapter<'a>> {
        let index = self.chapters.partition_point(|c| c.end_pts_us <= pts_us);
        let chapter = self.chapters.get(index)?;
        (chapter.start_pts_us <= pts_us).then_some(chapter)
    }
}

fn plain_title(raw: &str) -> Option<&str> {
    // Bound the original UTF-8 before scanning, including trimmed whitespace.
    if raw.len() > MAX_TITLE_BYTES
        || raw.chars().any(|c| {
            c.is_control()
                || matches!(c, '<' | '>' | '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
    {
        return None;
    }
    let title = raw.trim();
    (!title.is_empty()).then_some(title)
}

/// Validate in supplied order. Equal timestamps are ambiguous even for the
/// same slide. An empty list is valid for a recording without chapters.
pub fn build_chapter_marker_index<'a>(
    duration_us: u64,
    markers: &[ChapterMarker<'a>],
    overlay: Option<&SlideOverlayPlan>,
) -> Result<ChapterMarkerIndex<'a>, IndexError> {
    if duration_us == 0 {
        return Err(IndexError::InvalidDuration);
    }
    if markers.len() > MAX_CHAPTER_MARKERS {
        return Err(IndexError::TooManyMarkers);
    }

    let mut ids = BTreeSet::new();
    let mut chapters = Vec::with_capacity(markers.len());
    let mut previous = None;
    let mut input = markers.iter().enumerate().peekable();
    while let Some((index, marker)) = input.next() {
        let start = marker.start_pts_us;
        if start >= duration_us {
            return Err(IndexError::OutsideRecording { index });
        }
        if previous == Some(start) {
            return Err(IndexError::DuplicateTimestamp { index });
        }
        if previous.is_some_and(|pts| start < pts) {
            return Err(IndexError::TimestampRegression { index });
        }
        previous = Some(start);
        if marker.marker_id == 0 {
            return Err(IndexError::InvalidMarkerId { index });
        }
        if !ids.insert(marker.marker_id) {
            return Err(IndexError::DuplicateMarkerId { index });
        }
        let title = plain_title(marker.title).ok_or(IndexError::InvalidTitle { index })?;
        if let Some(id) = marker.slide_id {
            let slide = overlay.and_then(|plan| plan.slide_at(start));
            if slide.map(|s| s.slide_id) != Some(id) {
                return Err(IndexError::SlideMismatch { index });
            }
        }
        match marker.consent {
            Consent::Unknown => return Err(IndexError::UnknownConsent { index }),
            Consent::Withdrawn => continue,
            Consent::Granted => {}
        }
        // End at the next *input* marker, even if that marker is withdrawn.
        chapters.push(Chapter {
            marker_id: marker.marker_id,
            start_pts_us: start,
            end_pts_us: input
                .peek()
                .map_or(duration_us, |(_, next)| next.start_pts_us),
            title,
            slide_id: marker.slide_id,
        });
    }
    Ok(ChapterMarkerIndex { chapters })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slide_overlay_plan::{plan_slide_overlay, SlideAsset, SlideEvent};

    fn marker(marker_id: u64, start_pts_us: u64) -> ChapterMarker<'static> {
        ChapterMarker {
            marker_id,
            start_pts_us,
            title: "  简介  ",
            slide_id: None,
            consent: Consent::Granted,
        }
    }

    #[test]
    fn seeks_on_the_original_half_open_clock() -> Result<(), IndexError> {
        let index = build_chapter_marker_index(
            u64::MAX,
            &[marker(9, 5), marker(1, 15), marker(2, u64::MAX - 1)],
            None,
        )?;
        assert_eq!(index.chapters().len(), 3);
        assert_eq!(index.marker_at(5).map(|c| c.title), Some("简介"));
        for (pts, id) in [
            (4, None),
            (5, Some(9)),
            (14, Some(9)),
            (15, Some(1)),
            (u64::MAX - 2, Some(1)),
            (u64::MAX - 1, Some(2)),
            (u64::MAX, None),
        ] {
            assert_eq!(index.marker_at(pts).map(|c| c.marker_id), id);
        }
        assert_eq!(build_chapter_marker_index(1, &[], None)?.marker_at(0), None);
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_or_out_of_bounds_starts_in_input_order() {
        assert_eq!(
            build_chapter_marker_index(0, &[], None),
            Err(IndexError::InvalidDuration)
        );
        for (start, error) in [
            (4, IndexError::TimestampRegression { index: 1 }),
            (5, IndexError::DuplicateTimestamp { index: 1 }),
            (10, IndexError::OutsideRecording { index: 1 }),
            (u64::MAX, IndexError::OutsideRecording { index: 1 }),
        ] {
            assert_eq!(
                build_chapter_marker_index(10, &[marker(1, 5), marker(2, start)], None),
                Err(error)
            );
        }
    }

    #[test]
    fn checks_ids_and_order_even_across_withdrawals() {
        let hidden = ChapterMarker {
            consent: Consent::Withdrawn,
            ..marker(1, 0)
        };
        assert_eq!(
            build_chapter_marker_index(3, &[hidden, marker(2, 0)], None),
            Err(IndexError::DuplicateTimestamp { index: 1 })
        );
        for (last, error) in [
            (marker(0, 2), IndexError::InvalidMarkerId { index: 2 }),
            (marker(1, 2), IndexError::DuplicateMarkerId { index: 2 }),
        ] {
            assert_eq!(
                build_chapter_marker_index(3, &[hidden, marker(2, 1), last], None),
                Err(error)
            );
        }
    }

    #[test]
    fn bounds_raw_utf8_and_rejects_unsafe_titles_before_trimming() {
        let check = |title: &str| {
            build_chapter_marker_index(
                1,
                &[ChapterMarker {
                    title,
                    ..marker(1, 0)
                }],
                None,
            )
            .map(|_| ())
        };
        let full = "é".repeat(MAX_TITLE_BYTES / 2);
        assert_eq!(check(&full), Ok(()));
        assert_eq!(check("مرحبا بالعالم"), Ok(()));
        let invalid = Err(IndexError::InvalidTitle { index: 0 });
        assert_eq!(check(&format!("{full} ")), invalid);
        for control in '\u{2060}'..='\u{2065}' {
            assert_eq!(check(&control.to_string()), invalid);
        }
        for title in ["", " \u{3000}", "<b>", "\nTitle", "a\0b", "a\u{85}b"] {
            assert_eq!(check(title), invalid);
        }
        for control in [
            '\u{061c}', '\u{200b}', '\u{200e}', '\u{200f}', '\u{2028}', '\u{2029}', '\u{202a}',
            '\u{202c}', '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{feff}',
        ] {
            assert_eq!(check(&format!("A{control}B")), invalid);
        }
    }

    #[test]
    fn withdrawal_leaves_gaps_without_extending_neighbors() -> Result<(), IndexError> {
        let hidden = ChapterMarker {
            title: "Private",
            consent: Consent::Withdrawn,
            ..marker(2, 10)
        };
        let mut markers = [
            marker(1, 0),
            hidden,
            marker(3, 20),
            ChapterMarker {
                consent: Consent::Withdrawn,
                ..marker(4, 30)
            },
        ];
        let index = build_chapter_marker_index(40, &markers, None)?;
        assert_eq!(index.chapters().len(), 2);
        assert!(index.chapters().iter().all(|c| c.title == "简介"));
        assert_eq!(index.marker_at(0).map(|c| c.end_pts_us), Some(10));
        assert_eq!(index.marker_at(20).map(|c| c.end_pts_us), Some(30));
        for pts in [10, 19, 30, 39] {
            assert_eq!(index.marker_at(pts), None);
        }
        assert!(build_chapter_marker_index(40, &[hidden], None)?
            .chapters()
            .is_empty());
        markers[1].consent = Consent::Unknown;
        assert_eq!(
            build_chapter_marker_index(40, &markers, None),
            Err(IndexError::UnknownConsent { index: 1 })
        );
        Ok(())
    }

    #[test]
    fn jumps_must_match_the_overlay_at_the_boundary_and_on_revisits() -> Result<(), IndexError> {
        let event = |pts_us, end_pts_us, slide_id| SlideEvent {
            pts_us,
            end_pts_us,
            slide: SlideAsset {
                slide_id,
                slide_sha256: [1; 32],
                asset_sha256: [2; 32],
            },
        };
        let events = [event(5, 10, 7), event(10, 15, 8), event(15, 20, 7)];
        let plan = plan_slide_overlay(5..20, &events).unwrap();
        let jump = |id, pts, slide_id| ChapterMarker {
            slide_id: Some(slide_id),
            ..marker(id, pts)
        };
        let mut markers = [jump(1, 5, 7), jump(2, 10, 8), jump(3, 15, 7)];
        let index = build_chapter_marker_index(25, &markers, Some(&plan))?;
        assert_eq!(index.marker_at(10).and_then(|c| c.slide_id), Some(8));
        assert_eq!(index.marker_at(15).and_then(|c| c.slide_id), Some(7));
        markers[1].consent = Consent::Withdrawn;
        let filtered = build_chapter_marker_index(25, &markers, Some(&plan))?;
        assert_eq!(filtered.marker_at(10), None);
        assert!(filtered.chapters().iter().all(|c| c.slide_id == Some(7)));
        let mismatch = Err(IndexError::SlideMismatch { index: 0 });
        assert_eq!(build_chapter_marker_index(25, &markers, None), mismatch);
        for bad in [
            jump(1, 4, 7),
            jump(1, 10, 7),
            jump(1, 15, 0),
            jump(1, 20, 7),
        ] {
            assert_eq!(
                build_chapter_marker_index(25, &[bad], Some(&plan)),
                mismatch
            );
        }
        Ok(())
    }

    #[test]
    fn caps_input_before_redaction() -> Result<(), IndexError> {
        let end = MAX_CHAPTER_MARKERS as u64;
        let mut markers: Vec<_> = (0..end).map(|pts| marker(pts + 1, pts)).collect();
        let index = build_chapter_marker_index(end, &markers, None)?;
        assert_eq!(index.chapters().len(), MAX_CHAPTER_MARKERS);
        assert_eq!(index.marker_at(end - 1).map(|c| c.marker_id), Some(end));
        markers.push(ChapterMarker {
            consent: Consent::Withdrawn,
            ..marker(end + 1, end)
        });
        assert_eq!(
            build_chapter_marker_index(end + 1, &markers, None),
            Err(IndexError::TooManyMarkers)
        );
        Ok(())
    }
}
