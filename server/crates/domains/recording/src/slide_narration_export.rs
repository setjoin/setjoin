//! D17 Stage A. Check a decoded video manifest against the caller's independently
//! verified visible slides and narration takes in deck order. The caller hashes
//! the media and owns access checks. This module performs no media I/O.
#![forbid(unsafe_code)]

use crate::caption_sync_guard::{has_caption_text, MAX_CUE_BYTES};
use crate::transcript_cue_order_guard::MAX_DURATION_MS;
use std::collections::BTreeSet;

// Match the offline courseware limits without depending on the PPTX engine.
pub const MAX_SLIDES: usize = 256;
pub const MAX_SLIDE_MS: i64 = 3_600_000;
pub const MAX_CUES_PER_TRACK: usize = 1024;
pub const MAX_TOTAL_CUES: usize = 8192;
pub const MAX_TRACK_BYTES: usize = 256 * 1024;
pub const MAX_TEXT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioTrack {
    pub sha256: [u8; 32],
    /// Audio begins at the slide start and may finish before the slide ends.
    pub duration_ms: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlideBinding {
    pub slide_id: u32,
    pub slide_sha256: [u8; 32],
    pub audio: Option<AudioTrack>,
}

/// Half-open interval in milliseconds relative to this slide.
#[derive(Clone, Copy)]
pub struct CaptionCue<'a> {
    pub start_ms: i64,
    pub end_ms: i64,
    pub text: &'a str,
}

#[derive(Clone, Copy)]
pub struct SlideNarration<'a> {
    pub binding: SlideBinding,
    /// Absolute position on the video timeline, starting at zero.
    pub start_ms: i64,
    pub duration_ms: i64,
    /// One closed-caption track for this binding. Empty means missing.
    pub captions: &'a [CaptionCue<'a>],
}

pub struct VideoExportManifest<'a> {
    pub slides: &'a [SlideNarration<'a>],
    pub duration_ms: i64,
}

/// Missing lists contain stable slide IDs in deck order.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "check is_complete() before treating the export as fully narrated and captioned"]
pub struct ExportReport {
    pub duration_ms: i64,
    pub narration_ms: i64,
    pub missing_audio: Vec<u32>,
    pub missing_captions: Vec<u32>,
}

impl ExportReport {
    pub fn is_complete(&self) -> bool {
        self.missing_audio.is_empty() && self.missing_captions.is_empty()
    }
}

/// Slide and cue positions are zero-based. Diagnostics never include speech.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportError {
    SlideCount,
    SlideBinding { slide: usize },
    AudioBinding { slide: usize },
    SlideTiming { slide: usize },
    AudioTiming { slide: usize },
    CaptionTiming { slide: usize, cue: usize },
    CaptionText { slide: usize, cue: usize },
    CaptionLimit { slide: usize },
    DurationExceeded,
    DurationMismatch,
}

/// Require exactly one contiguous scene per visible slide. Missing media is
/// reportable, but a substituted take or an invalid cue invalidates the manifest
/// even when another slide is incomplete.
pub fn validate_slide_narration_export(
    expected: &[SlideBinding],
    manifest: &VideoExportManifest<'_>,
) -> Result<ExportReport, ExportError> {
    if !(1..=MAX_SLIDES).contains(&expected.len()) || manifest.slides.len() != expected.len() {
        return Err(ExportError::SlideCount);
    }

    let mut seen = BTreeSet::new();
    let mut captions = CaptionBudget {
        cues: MAX_TOTAL_CUES,
        bytes: MAX_TEXT_BYTES,
    };
    let mut report = ExportReport {
        duration_ms: 0,
        narration_ms: 0,
        missing_audio: Vec::new(),
        missing_captions: Vec::new(),
    };
    for (slide, (source, scene)) in expected.iter().zip(manifest.slides).enumerate() {
        let binding = scene.binding;
        if source.slide_id == 0
            || !seen.insert(source.slide_id)
            || binding.slide_id != source.slide_id
            || source.slide_sha256 == [0; 32]
            || binding.slide_sha256 != source.slide_sha256
        {
            return Err(ExportError::SlideBinding { slide });
        }
        if scene.start_ms != report.duration_ms || !(1..=MAX_SLIDE_MS).contains(&scene.duration_ms)
        {
            return Err(ExportError::SlideTiming { slide });
        }
        report.duration_ms = report
            .duration_ms
            .checked_add(scene.duration_ms)
            .filter(|&total| total <= MAX_DURATION_MS)
            .ok_or(ExportError::DurationExceeded)?;

        // An omitted reference cannot extend the caption clock past a known take.
        let mut caption_end = scene.duration_ms;
        if let Some(track) = source.audio {
            if track.sha256 == [0; 32] {
                return Err(ExportError::AudioBinding { slide });
            }
            if !(1..=scene.duration_ms).contains(&track.duration_ms) {
                return Err(ExportError::AudioTiming { slide });
            }
            caption_end = track.duration_ms;
        }
        if let Some(track) = binding.audio {
            if Some(track) != source.audio {
                return Err(ExportError::AudioBinding { slide });
            }
            report.narration_ms = report
                .narration_ms
                .checked_add(track.duration_ms)
                .ok_or(ExportError::DurationExceeded)?;
        } else {
            report.missing_audio.push(source.slide_id);
        }
        if scene.captions.is_empty() {
            report.missing_captions.push(source.slide_id);
        }
        captions.validate_track(slide, scene.captions, caption_end)?;
    }
    if report.duration_ms != manifest.duration_ms {
        return Err(ExportError::DurationMismatch);
    }
    Ok(report)
}

struct CaptionBudget {
    cues: usize,
    bytes: usize,
}

impl CaptionBudget {
    fn validate_track(
        &mut self,
        slide: usize,
        cues: &[CaptionCue<'_>],
        duration_ms: i64,
    ) -> Result<(), ExportError> {
        let limit = ExportError::CaptionLimit { slide };
        if cues.len() > MAX_CUES_PER_TRACK {
            return Err(limit);
        }
        self.cues = self.cues.checked_sub(cues.len()).ok_or(limit)?;
        let mut track_bytes = MAX_TRACK_BYTES;
        let mut previous_end = 0;
        for (cue, item) in cues.iter().enumerate() {
            if item.start_ms < previous_end
                || item.start_ms >= item.end_ms
                || item.end_ms > duration_ms
            {
                return Err(ExportError::CaptionTiming { slide, cue });
            }
            previous_end = item.end_ms;
            let text = item.text;
            track_bytes = track_bytes.checked_sub(text.len()).ok_or(limit)?;
            self.bytes = self.bytes.checked_sub(text.len()).ok_or(limit)?;
            if text.len() > MAX_CUE_BYTES
                || text.contains(['\r', '\0'])
                || text.contains("-->")
                || text.split('\n').any(|line| !has_caption_text(line))
            {
                return Err(ExportError::CaptionText { slide, cue });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAKE: AudioTrack = AudioTrack {
        sha256: [2; 32],
        duration_ms: 800,
    };
    const A: SlideBinding = SlideBinding {
        slide_id: 300,
        slide_sha256: [1; 32],
        audio: Some(TAKE),
    };
    const B: SlideBinding = SlideBinding {
        slide_id: 256,
        slide_sha256: [3; 32],
        audio: Some(AudioTrack {
            sha256: [4; 32],
            duration_ms: 1000,
        }),
    };

    const fn cue(start_ms: i64, end_ms: i64) -> CaptionCue<'static> {
        CaptionCue {
            start_ms,
            end_ms,
            text: "Hello",
        }
    }

    const FIRST: SlideNarration<'static> = SlideNarration {
        binding: A,
        start_ms: 0,
        duration_ms: 1000,
        captions: &[cue(0, 400), cue(400, 800)],
    };
    const SECOND: SlideNarration<'static> = SlideNarration {
        binding: B,
        start_ms: 1000,
        duration_ms: 1000,
        captions: &[cue(0, 1000)],
    };

    fn check(
        expected: &[SlideBinding],
        slides: &[SlideNarration<'_>],
        duration_ms: i64,
    ) -> Result<ExportReport, ExportError> {
        validate_slide_narration_export(
            expected,
            &VideoExportManifest {
                slides,
                duration_ms,
            },
        )
    }

    #[test]
    fn accepts_adjacent_local_cues_and_trailing_silence() -> Result<(), ExportError> {
        let report = check(&[A, B], &[FIRST, SECOND], 2000)?;
        assert!(report.is_complete());
        assert_eq!(report.duration_ms, 2000);
        assert_eq!(report.narration_ms, 1800);
        Ok(())
    }

    #[test]
    fn reports_missing_media_independently_in_deck_order() -> Result<(), ExportError> {
        let mut first = FIRST;
        first.binding.audio = None;
        assert!(!check(&[A], &[first], 1000)?.is_complete());
        let mut second = SECOND;
        second.captions = &[];
        assert!(!check(&[A, B], &[FIRST, second], 2000)?.is_complete());
        let report = check(&[A, B], &[first, second], 2000)?;
        assert!(!report.is_complete());
        assert_eq!(report.missing_audio, [300]);
        assert_eq!(report.missing_captions, [256]);
        assert_eq!(report.narration_ms, 1000);

        second.binding.audio = None;
        let report = check(&[A, second.binding], &[first, second], 2000)?;
        assert_eq!(report.missing_audio, [300, 256]);
        assert_eq!(report.missing_captions, [256]);
        assert_eq!(report.narration_ms, 0);
        Ok(())
    }

    #[test]
    fn requires_the_entire_ordered_deck_and_unique_nonzero_ids() {
        assert_eq!(check(&[], &[], 0), Err(ExportError::SlideCount));
        assert_eq!(check(&[A, B], &[FIRST], 1000), Err(ExportError::SlideCount));
        assert_eq!(
            check(&[A], &[FIRST, SECOND], 2000),
            Err(ExportError::SlideCount)
        );
        assert_eq!(
            check(&[B, A], &[FIRST, SECOND], 2000),
            Err(ExportError::SlideBinding { slide: 0 })
        );
        let duplicate = SlideNarration {
            binding: A,
            ..SECOND
        };
        assert_eq!(
            check(&[A, A], &[FIRST, duplicate], 2000),
            Err(ExportError::SlideBinding { slide: 1 })
        );
        for binding in [
            SlideBinding { slide_id: 0, ..A },
            SlideBinding {
                slide_sha256: [0; 32],
                ..A
            },
        ] {
            assert_eq!(
                check(&[binding], &[SlideNarration { binding, ..FIRST }], 1000),
                Err(ExportError::SlideBinding { slide: 0 })
            );
        }
    }

    #[test]
    fn pins_every_digest_byte_and_the_verified_take_duration() {
        let mut changed = FIRST;
        changed.binding.slide_sha256[31] ^= 1;
        assert_eq!(
            check(&[A], &[changed], 1000),
            Err(ExportError::SlideBinding { slide: 0 })
        );
        let mut altered = TAKE;
        altered.sha256[31] ^= 1;
        let error = Err(ExportError::AudioBinding { slide: 0 });
        for audio in [
            Some(altered),
            B.audio,
            Some(AudioTrack {
                duration_ms: 799,
                ..TAKE
            }),
        ] {
            let mut scene = FIRST;
            scene.binding.audio = audio;
            assert_eq!(check(&[A], &[scene], 1000), error);
        }
        let silent = SlideBinding { audio: None, ..A };
        assert_eq!(check(&[silent], &[FIRST], 1000), error);
        let mut zero = FIRST;
        zero.binding.audio = Some(AudioTrack {
            sha256: [0; 32],
            ..TAKE
        });
        assert_eq!(check(&[zero.binding], &[zero], 1000), error);
    }

    #[test]
    fn rejects_gaps_overlaps_invalid_durations_and_false_totals() {
        for start_ms in [i64::MIN, -1, 0, 999, 1001, i64::MAX] {
            let second = SlideNarration { start_ms, ..SECOND };
            assert_eq!(
                check(&[A, B], &[FIRST, second], 2000),
                Err(ExportError::SlideTiming { slide: 1 })
            );
        }
        for duration_ms in [i64::MIN, -1, 0, MAX_SLIDE_MS + 1, i64::MAX] {
            let scene = SlideNarration {
                duration_ms,
                ..FIRST
            };
            assert_eq!(
                check(&[A], &[scene], duration_ms),
                Err(ExportError::SlideTiming { slide: 0 })
            );
        }
        for duration_ms in [-1, 0, 1001, i64::MAX] {
            let mut scene = FIRST;
            scene.binding.audio = Some(AudioTrack {
                duration_ms,
                ..TAKE
            });
            assert_eq!(
                check(&[scene.binding], &[scene], 1000),
                Err(ExportError::AudioTiming { slide: 0 })
            );
        }
        assert_eq!(
            check(&[A], &[FIRST], 800),
            Err(ExportError::DurationMismatch)
        );
    }

    #[test]
    fn checks_local_intervals_even_with_missing_media() {
        for (start, end) in [
            (i64::MIN, -1),
            (-1, 100),
            (0, 0),
            (50, 49),
            (0, 801),
            (0, i64::MAX),
        ] {
            let captions = [cue(start, end)];
            let mut scene = SlideNarration {
                captions: &captions,
                ..FIRST
            };
            scene.binding.audio = None;
            assert_eq!(
                check(&[A], &[scene], 1000),
                Err(ExportError::CaptionTiming { slide: 0, cue: 0 })
            );
        }
        let first = SlideNarration {
            captions: &[],
            ..FIRST
        };
        for start in [0, 200, 399] {
            let captions = [cue(200, 400), cue(start, 600)];
            let second = SlideNarration {
                captions: &captions,
                ..SECOND
            };
            assert_eq!(
                check(&[A, B], &[first, second], 2000),
                Err(ExportError::CaptionTiming { slide: 1, cue: 1 })
            );
        }
    }

    #[test]
    fn blank_or_malformed_cues_cannot_supply_missing_captions() {
        for text in [
            "",
            "  ",
            "a\n\nb",
            "a\0",
            "a\rb",
            "a --> b",
            "\u{200b}",
            "a\n\u{200d}\u{ad}",
        ] {
            let captions = [CaptionCue {
                text,
                ..cue(0, 400)
            }];
            let scene = SlideNarration {
                captions: &captions,
                ..FIRST
            };
            assert_eq!(
                check(&[A], &[scene], 1000),
                Err(ExportError::CaptionText { slide: 0, cue: 0 })
            );
        }
    }

    #[test]
    fn bounds_cue_counts_and_utf8_bytes_per_track_and_across_slides() -> Result<(), ExportError> {
        let full = "é".repeat(MAX_CUE_BYTES / 2);
        for (count, text, tracks) in [(1024, "a", 8), (64, full.as_str(), 4)] {
            let cues: Vec<_> = (0..=count)
                .map(|i| CaptionCue {
                    start_ms: i,
                    end_ms: i + 1,
                    text,
                })
                .collect();
            let mut expected = Vec::new();
            let mut slides = Vec::new();
            for index in 0..tracks {
                let binding = SlideBinding {
                    slide_id: index + 1,
                    audio: None,
                    ..A
                };
                expected.push(binding);
                slides.push(SlideNarration {
                    binding,
                    start_ms: i64::from(index) * 2000,
                    duration_ms: 2000,
                    captions: &cues[..cues.len() - 1],
                });
            }
            let duration = i64::from(tracks) * 2000;
            assert_eq!(check(&expected, &slides, duration)?.duration_ms, duration);
            expected.push(A);
            slides.push(SlideNarration {
                start_ms: duration,
                ..FIRST
            });
            assert_eq!(
                check(&expected, &slides, duration + 1000),
                Err(ExportError::CaptionLimit {
                    slide: slides.len() - 1
                })
            );
            let over = SlideNarration {
                captions: &cues,
                ..slides[0]
            };
            assert_eq!(
                check(&[over.binding], &[over], 2000),
                Err(ExportError::CaptionLimit { slide: 0 })
            );
        }
        Ok(())
    }

    #[test]
    fn exact_day_then_one_millisecond_over() -> Result<(), ExportError> {
        let mut expected = Vec::new();
        let mut slides = Vec::new();
        for i in 0..24 {
            let binding = SlideBinding {
                slide_id: i + 1,
                ..A
            };
            expected.push(binding);
            slides.push(SlideNarration {
                binding,
                start_ms: i64::from(i) * MAX_SLIDE_MS,
                duration_ms: MAX_SLIDE_MS,
                ..FIRST
            });
        }
        assert!(check(&expected, &slides, 86_400_000)?.is_complete());
        let silent = SlideBinding { audio: None, ..A };
        expected.push(silent);
        slides.push(SlideNarration {
            binding: silent,
            start_ms: 86_400_000,
            duration_ms: 1,
            captions: &[],
        });
        assert_eq!(
            check(&expected, &slides, 86_400_001),
            Err(ExportError::DurationExceeded)
        );
        Ok(())
    }
}
