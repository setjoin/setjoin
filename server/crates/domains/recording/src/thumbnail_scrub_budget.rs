//! Thumbnail preflight and scrubbing for one immutable recording rendition.
//! Supply verified sprite measurements and frame provenance on the recording's
//! absolute microsecond clock. This module neither decodes nor serves images.

#![forbid(unsafe_code)]

use crate::dvr_seek_window::{DvrSeekWindow, PlaybackSnapshot, SeekError, SeekTarget};
use crate::hls_segment_manifest::{MAX_SEGMENT_DURATION_US, MAX_TOTAL_DURATION_US};
use setjoin_contracts::{authority::AuthorityKey, ids::RecordingId};
use std::ops::Range;

pub const MAX_SPRITES: usize = 256;
pub const MAX_FRAMES: usize = 10_000;
pub const MAX_TILE_DIMENSION: u32 = 512;
pub const MAX_SPRITE_DIMENSION: u32 = 4096;
/// Bound decoded work independently of compression. Allows 24 hours at
/// one 160 x 90 thumbnail every ten seconds.
pub const MAX_TOTAL_PIXELS: u64 = 128 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_INTERVAL_US: u64 = MAX_SEGMENT_DURATION_US;

#[derive(Clone, Copy)]
pub struct ThumbnailSprite<'a> {
    pub width_px: u32,
    pub height_px: u32,
    pub tile_width_px: u32,
    pub tile_height_px: u32,
    pub encoded_bytes: u64,
    /// One half-open interval per tile in row-major order. The start is the
    /// verified source PTS of the still, the end its exclusive display limit.
    pub intervals_us: &'a [Range<u64>],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestError {
    InvalidWindow,
    InvalidSpriteCount,
    InvalidFrameCount,
    InvalidGrid { sprite: usize },
    PixelBudgetExceeded,
    InvalidByteCount,
    InvalidInterval { sprite: usize, tile: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThumbnailBudget {
    pub frames: usize,
    pub pixels: u64,
    pub encoded_bytes: u64,
}

pub struct ThumbnailManifest<'a> {
    sprites: &'a [ThumbnailSprite<'a>],
    budget: ThumbnailBudget,
}

fn grid_pixels(sheet: ThumbnailSprite<'_>) -> Option<u64> {
    let cells = |size: u32, tile: u32| {
        if !(1..=MAX_SPRITE_DIMENSION).contains(&size)
            || !(1..=MAX_TILE_DIMENSION).contains(&tile)
            || !size.is_multiple_of(tile)
        {
            return None;
        }
        size.checked_div(tile)
    };
    let columns = cells(sheet.width_px, sheet.tile_width_px)?;
    let rows = cells(sheet.height_px, sheet.tile_height_px)?;
    if usize::try_from(columns.checked_mul(rows)?).ok()? != sheet.intervals_us.len() {
        return None;
    }
    u64::from(sheet.width_px).checked_mul(u64::from(sheet.height_px))
}

/// Count all tiles before consent filtering. Reject unordered or overlapping
/// intervals across sheet boundaries. Uncovered time stays blank.
pub fn validate_thumbnail_manifest<'a>(
    window_us: Range<u64>,
    sprites: &'a [ThumbnailSprite<'a>],
) -> Result<ThumbnailManifest<'a>, ManifestError> {
    if !matches!(
        window_us.end.checked_sub(window_us.start),
        Some(1..=MAX_TOTAL_DURATION_US)
    ) {
        return Err(ManifestError::InvalidWindow);
    }
    if !(1..=MAX_SPRITES).contains(&sprites.len()) {
        return Err(ManifestError::InvalidSpriteCount);
    }
    let mut budget = ThumbnailBudget {
        frames: 0,
        pixels: 0,
        encoded_bytes: 0,
    };
    let mut cursor = window_us.start;
    for (sprite, &sheet) in sprites.iter().enumerate() {
        budget.frames = budget
            .frames
            .checked_add(sheet.intervals_us.len())
            .filter(|&n| !sheet.intervals_us.is_empty() && n <= MAX_FRAMES)
            .ok_or(ManifestError::InvalidFrameCount)?;
        let pixels = grid_pixels(sheet).ok_or(ManifestError::InvalidGrid { sprite })?;
        budget.pixels = budget
            .pixels
            .checked_add(pixels)
            .filter(|&n| n <= MAX_TOTAL_PIXELS)
            .ok_or(ManifestError::PixelBudgetExceeded)?;
        budget.encoded_bytes = budget
            .encoded_bytes
            .checked_add(sheet.encoded_bytes)
            .filter(|&n| sheet.encoded_bytes != 0 && n <= MAX_TOTAL_BYTES)
            .ok_or(ManifestError::InvalidByteCount)?;
        for (tile, interval) in sheet.intervals_us.iter().enumerate() {
            if interval.start < cursor
                || interval.end > window_us.end
                || !matches!(
                    interval.end.checked_sub(interval.start),
                    Some(1..=MAX_INTERVAL_US)
                )
            {
                return Err(ManifestError::InvalidInterval { sprite, tile });
            }
            cursor = interval.end;
        }
    }
    Ok(ThumbnailManifest { sprites, budget })
}

/// Zero-based coordinates within this immutable manifest only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tile {
    pub sprite: usize,
    pub tile: usize,
}

impl ThumbnailManifest<'_> {
    pub fn budget(&self) -> ThumbnailBudget {
        self.budget
    }

    fn candidate(&self, pts_us: u64) -> Option<(Tile, &Range<u64>)> {
        let sprite = self.sprites.partition_point(|sheet| {
            sheet
                .intervals_us
                .last()
                .is_some_and(|last| last.end <= pts_us)
        });
        let intervals = self.sprites.get(sprite)?.intervals_us;
        let tile = intervals.partition_point(|span| span.end <= pts_us);
        let span = intervals.get(tile)?;
        span.contains(&pts_us)
            .then_some((Tile { sprite, tile }, span))
    }
}

/// Keep one scrubber per viewer and rendition across seeks and consent changes.
/// T is a handle to a single isolated crop. Never expose a sheet to a viewer.
pub struct ThumbnailScrubber<'a, T> {
    manifest: ThumbnailManifest<'a>,
    playback: DvrSeekWindow,
    cached: Option<(Tile, T)>,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum Preview<'a, T> {
    Blank,
    Frame(&'a T),
}

impl<'a, T> ThumbnailScrubber<'a, T> {
    pub fn new(
        manifest: ThumbnailManifest<'a>,
        tenant_id: i64,
        recording: RecordingId,
        authority: AuthorityKey,
    ) -> Result<Self, SeekError> {
        Ok(Self {
            manifest,
            playback: DvrSeekWindow::new(tenant_id, recording, authority)?,
            cached: None,
        })
    }

    /// Recheck the complete current playback snapshot even on cache hits and
    /// misses. Hold the grant through display and scrub again on any change.
    /// Replace the display on every result, clearing it immediately on Blank.
    /// The trusted loader returns only the exact crop from this rendition
    /// or None on failure. Never key a shared cache by tile coordinates alone.
    pub fn scrub<'s>(
        &mut self,
        pts_us: u64,
        authorize: impl FnOnce(RecordingId) -> Option<PlaybackSnapshot<'s>>,
        load: impl FnOnce(Tile) -> Option<T>,
    ) -> Preview<'_, T> {
        let candidate = self.manifest.candidate(pts_us);
        // Seek from the start so a gap on either side of the pointer blanks
        // the whole tile. Even a hole must advance the DVR redaction history.
        let start = candidate.map_or(pts_us, |(_, span)| span.start);
        let seek = self.playback.evaluate(SeekTarget::PtsUs(start), authorize);
        let allowed = match (candidate, seek) {
            (Some((tile, span)), Ok(decision)) if span.end <= decision.play_until_pts_us => tile,
            _ => {
                self.cached = None;
                return Preview::Blank;
            }
        };
        if self.cached.as_ref().map(|(tile, _)| *tile) != Some(allowed) {
            self.cached = None;
            self.cached = load(allowed).map(|frame| (allowed, frame));
        }
        match &self.cached {
            Some((_, frame)) => Preview::Frame(frame),
            None => Preview::Blank,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hls_segment_manifest::ManifestFence;
    use crate::transcript_retention_plan::{Consent, LegalHold, Participant};
    use setjoin_contracts::{
        authority::ResourceScope,
        ids::{ActorId, Generation, MeetingId},
    };
    use std::slice::from_ref;

    const SHEET: ThumbnailSprite<'static> = ThumbnailSprite {
        width_px: 320,
        height_px: 90,
        tile_width_px: 160,
        tile_height_px: 90,
        encoded_bytes: 100,
        intervals_us: &[10..20, 20..30],
    };
    const SHEETS: [ThumbnailSprite<'static>; 2] = [
        SHEET,
        ThumbnailSprite {
            intervals_us: &[40..50, 50..60],
            ..SHEET
        },
    ];

    fn validate(sprites: &[ThumbnailSprite<'_>]) -> Result<ThumbnailBudget, ManifestError> {
        validate_thumbnail_manifest(0..MAX_TOTAL_DURATION_US, sprites).map(|m| m.budget())
    }

    #[test]
    fn charges_all_sheets_and_rejects_zero_excess_and_overflowing_bytes() {
        let second = ThumbnailSprite {
            encoded_bytes: MAX_TOTAL_BYTES - SHEET.encoded_bytes,
            ..SHEETS[1]
        };
        assert_eq!(
            validate(&[SHEET, second]),
            Ok(ThumbnailBudget {
                frames: 4,
                pixels: 57_600,
                encoded_bytes: MAX_TOTAL_BYTES,
            })
        );
        for encoded_bytes in [0, second.encoded_bytes + 1, u64::MAX] {
            assert_eq!(
                validate(&[
                    SHEET,
                    ThumbnailSprite {
                        encoded_bytes,
                        ..second
                    }
                ]),
                Err(ManifestError::InvalidByteCount)
            );
        }
    }

    #[test]
    fn caps_input_counts_before_traversing_excess_tiles() {
        assert_eq!(validate(&[]), Err(ManifestError::InvalidSpriteCount));
        assert_eq!(
            validate(&[SHEET; MAX_SPRITES + 1]),
            Err(ManifestError::InvalidSpriteCount)
        );
        assert_eq!(
            validate(&[ThumbnailSprite {
                intervals_us: &[],
                ..SHEET
            }]),
            Err(ManifestError::InvalidFrameCount)
        );
        let spans: Vec<_> = (0..MAX_FRAMES as u64).map(|i| i..i + 1).collect();
        let full = ThumbnailSprite {
            width_px: 100,
            height_px: 100,
            tile_width_px: 1,
            tile_height_px: 1,
            intervals_us: &spans,
            ..SHEET
        };
        assert_eq!(validate(&[full]).unwrap().frames, MAX_FRAMES);
        assert_eq!(
            validate(&[full, SHEET]),
            Err(ManifestError::InvalidFrameCount)
        );
    }

    #[test]
    fn requires_exact_grid_and_bounds_both_axes() {
        for (width_px, height_px, tile_width_px, tile_height_px) in [
            (0, 90, 160, 90),
            (320, 0, 160, 90),
            (320, 90, 0, 90),
            (320, 90, 160, 0),
            (321, 90, 160, 90),
            (320, 91, 160, 90),
            (320, 180, 160, 90),
            (160, 90, 160, 90),
            (1026, 90, 513, 90),
            (320, 513, 160, 513),
            (u32::MAX, u32::MAX, 1, 1),
        ] {
            assert_eq!(
                validate(&[ThumbnailSprite {
                    width_px,
                    height_px,
                    tile_width_px,
                    tile_height_px,
                    ..SHEET
                }]),
                Err(ManifestError::InvalidGrid { sprite: 0 })
            );
        }
    }

    #[test]
    fn tiny_encoded_sizes_do_not_bypass_the_pixel_limit() {
        let spans: Vec<_> = (0..576).map(|i| i..i + 1).collect();
        let mut sheets: Vec<_> = spans
            .chunks(64)
            .map(|intervals_us| ThumbnailSprite {
                width_px: 4096,
                height_px: 4096,
                tile_width_px: 512,
                tile_height_px: 512,
                encoded_bytes: 1,
                intervals_us,
            })
            .collect();
        assert_eq!(validate(&sheets), Err(ManifestError::PixelBudgetExceeded));
        sheets.pop();
        assert_eq!(validate(&sheets).unwrap().pixels, MAX_TOTAL_PIXELS);
    }

    #[test]
    fn validates_clock_bounds_and_order_without_sorting_or_extending_frames() {
        for window in [
            0..0,
            Range { start: 9, end: 1 },
            0..MAX_TOTAL_DURATION_US + 1,
        ] {
            assert_eq!(
                validate_thumbnail_manifest(window, &SHEETS).err(),
                Some(ManifestError::InvalidWindow)
            );
        }
        for window in [11..60, 10..59] {
            assert!(matches!(
                validate_thumbnail_manifest(window, &SHEETS),
                Err(ManifestError::InvalidInterval { .. })
            ));
        }
        for span in [
            10..20,
            9..10,
            19..21,
            20..20,
            Range { start: 21, end: 20 },
            20..21 + MAX_INTERVAL_US,
        ] {
            let intervals_us = [10..20, span];
            assert_eq!(
                validate(&[ThumbnailSprite {
                    intervals_us: &intervals_us,
                    ..SHEET
                }]),
                Err(ManifestError::InvalidInterval { sprite: 0, tile: 1 })
            );
        }
        assert_eq!(
            validate(&[SHEET, SHEET]),
            Err(ManifestError::InvalidInterval { sprite: 1, tile: 0 })
        );
        let end = u64::MAX;
        let start = end - MAX_INTERVAL_US - 1;
        let intervals_us = [start..end - 1, end - 1..end];
        let last = [ThumbnailSprite {
            intervals_us: &intervals_us,
            ..SHEET
        }];
        assert!(validate_thumbnail_manifest(start..end, &last).is_ok());
    }

    fn snapshot(consent_gaps: &[Range<u64>]) -> PlaybackSnapshot<'_> {
        let actor = ActorId::new(1).unwrap();
        PlaybackSnapshot {
            tenant_id: 2,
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
            window_us: 0..70,
            consent_gaps,
        }
    }

    fn scrubber() -> ThumbnailScrubber<'static, Tile> {
        let s = snapshot(&[]);
        let manifest = validate_thumbnail_manifest(0..70, &SHEETS).unwrap();
        ThumbnailScrubber::new(manifest, s.tenant_id, s.fence.recording, s.fence.authority).unwrap()
    }

    #[test]
    fn half_open_lookup_never_extends_a_cached_tile_into_a_hole() {
        let mut scrubber = scrubber();
        for pts in (0..=70).chain((0..=70).rev()).chain([u64::MAX]) {
            let preview = scrubber.scrub(pts, |_| Some(snapshot(&[])), Some);
            let expected = match pts {
                10..20 => Preview::Frame(&Tile { sprite: 0, tile: 0 }),
                20..30 => Preview::Frame(&Tile { sprite: 0, tile: 1 }),
                40..50 => Preview::Frame(&Tile { sprite: 1, tile: 0 }),
                50..60 => Preview::Frame(&Tile { sprite: 1, tile: 1 }),
                _ => Preview::Blank,
            };
            assert_eq!(preview, expected);
        }
    }

    #[test]
    fn a_one_microsecond_withdrawal_blanks_the_entire_cached_interval_only() {
        for start in 10..20 {
            let mut scrubber = scrubber();
            let first = Tile { sprite: 0, tile: 0 };
            assert_eq!(
                scrubber.scrub(10, |_| Some(snapshot(&[])), Some),
                Preview::Frame(&first)
            );
            assert_eq!(
                scrubber.scrub(19, |_| Some(snapshot(&[])), |_| None),
                Preview::Frame(&first)
            );
            let gap = start..start + 1;
            for pts in 10..20 {
                assert_eq!(
                    scrubber.scrub(pts, |_| Some(snapshot(from_ref(&gap))), Some),
                    Preview::Blank
                );
                assert!(scrubber.cached.is_none());
            }
            assert_eq!(
                scrubber.scrub(15, |_| Some(snapshot(&[])), Some),
                Preview::Blank
            );
            assert_eq!(
                scrubber.scrub(20, |_| Some(snapshot(from_ref(&gap))), Some),
                Preview::Frame(&Tile { sprite: 0, tile: 1 })
            );
        }
    }

    #[test]
    fn a_missed_seek_still_records_redactions_and_never_loads_a_denied_tile() {
        let mut scrubber = scrubber();
        let mut loads = 0;
        let mut load = |tile| {
            loads += 1;
            Some(tile)
        };
        for (pts, gaps) in [
            (35, from_ref(&(10..20))),
            (15, &[]),
            (15, from_ref(&(10..20))),
        ] {
            assert_eq!(
                scrubber.scrub(pts, |_| Some(snapshot(gaps)), &mut load),
                Preview::Blank
            );
        }
        assert_eq!(loads, 0);
    }

    #[test]
    fn a_crop_must_fit_entirely_inside_the_current_playback_window() {
        let mut scrubber = scrubber();
        for (window_us, visible) in [(0..19, false), (10..20, true), (11..30, false)] {
            let current = PlaybackSnapshot {
                window_us,
                ..snapshot(&[])
            };
            let preview = scrubber.scrub(15, |_| Some(current), Some);
            assert_eq!(matches!(preview, Preview::Frame(_)), visible);
        }
    }

    #[test]
    fn missing_or_invalid_evidence_and_load_failures_clear_the_cache() {
        let mut scrubber = scrubber();
        let mut deny = |current| {
            assert!(matches!(
                scrubber.scrub(15, |_| Some(snapshot(&[])), Some),
                Preview::Frame(_)
            ));
            assert_eq!(scrubber.scrub(15, |_| current, Some), Preview::Blank);
            assert!(scrubber.cached.is_none());
        };
        deny(None);
        deny(Some(snapshot(&[30..50, 40..60])));
        let mut withdrawn = snapshot(&[]);
        withdrawn.participant.consent = Consent::Withdrawn;
        deny(Some(withdrawn));
        let mut stale = snapshot(&[]);
        stale.fence.authority.generation = Generation(4);
        deny(Some(stale));
        assert!(matches!(
            scrubber.scrub(15, |_| Some(snapshot(&[])), Some),
            Preview::Frame(_)
        ));
        assert_eq!(
            scrubber.scrub(25, |_| Some(snapshot(&[])), |_| None),
            Preview::Blank
        );
        assert!(scrubber.cached.is_none());
    }
}
