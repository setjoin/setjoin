//! Build a plain-text WebVTT track from one recording's ordered captions.
//! Supply the complete, trusted consent gaps for this rendition and recheck
//! them at delivery. This in-memory guard grants no playback or export rights.
#![forbid(unsafe_code)]

use crate::dvr_seek_window::MAX_CONSENT_GAPS;
use crate::hls_segment_manifest::MAX_TOTAL_DURATION_US;
use crate::transcript_cue_order_guard::forbidden_char;
use crate::transcript_retention_plan::MAX_SEGMENTS;
use std::fmt::{self, Write};
use std::ops::Range;

pub const MAX_CUES: usize = MAX_SEGMENTS;
pub const MAX_CUE_BYTES: usize = 4096;
/// Raw UTF-8, including controls, whitespace and cues that will be omitted.
pub const MAX_TOTAL_TEXT_BYTES: usize = 4 * 1024 * 1024;
/// Only compensate a measured subsecond clock offset. Never infer drift
/// from silence, reorder cues or move individual boundaries to repair overlap.
pub const MAX_CORRECTION_US: u64 = 500_000;

#[derive(Clone, Copy)]
pub struct CaptionCue<'a> {
    pub start_pts_us: u64,
    pub end_pts_us: u64,
    /// Untrusted plain text, without cue identifiers or WebVTT settings.
    pub text: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptionError {
    InvalidRecording,
    ExcessiveCorrection,
    TooManyGaps,
    InvalidGap { index: usize },
    TooManyCues,
    InvalidInterval { index: usize },
    OutsideRecording { index: usize },
    OverlapOrRegression { index: usize },
    NoWholeMillisecond { index: usize },
    InvalidText { index: usize },
    TrackTooLarge,
    Encoding,
}

/// All input intervals are half-open absolute presentation times in microseconds.
/// A positive correction delays every cue. Both clocks must fit the recording.
/// Omit the entire cue if any part of its path intersects a consent gap.
/// Return only a complete track, with a header alone for silence or full redaction.
pub fn build_webvtt(
    recording_us: Range<u64>,
    cues: &[CaptionCue<'_>],
    consent_gaps: &[Range<u64>],
    correction_us: i64,
) -> Result<String, CaptionError> {
    let duration = recording_us
        .end
        .checked_sub(recording_us.start)
        .ok_or(CaptionError::InvalidRecording)?;
    if !(1..=MAX_TOTAL_DURATION_US).contains(&duration) {
        return Err(CaptionError::InvalidRecording);
    }
    if correction_us.unsigned_abs() > MAX_CORRECTION_US {
        return Err(CaptionError::ExcessiveCorrection);
    }
    if cues.len() > MAX_CUES {
        return Err(CaptionError::TooManyCues);
    }
    if consent_gaps.len() > MAX_CONSENT_GAPS {
        return Err(CaptionError::TooManyGaps);
    }
    let mut cursor = recording_us.start;
    for (index, gap) in consent_gaps.iter().enumerate() {
        if gap.is_empty() || gap.start < cursor || gap.end > recording_us.end {
            return Err(CaptionError::InvalidGap { index });
        }
        cursor = gap.end;
    }

    let mut output = String::from("WEBVTT\n\n");
    let mut remaining = MAX_TOTAL_TEXT_BYTES;
    let mut gaps = consent_gaps.iter().peekable();
    let mut previous_end = recording_us.start;
    for (index, cue) in cues.iter().enumerate() {
        let start = cue.start_pts_us;
        let end = cue.end_pts_us;
        if start >= end {
            return Err(CaptionError::InvalidInterval { index });
        }
        let outside = CaptionError::OutsideRecording { index };
        let corrected_start = start.checked_add_signed(correction_us).ok_or(outside)?;
        let corrected_end = end.checked_add_signed(correction_us).ok_or(outside)?;
        let earliest = start.min(corrected_start);
        let latest = end.max(corrected_end);
        if earliest < recording_us.start || latest > recording_us.end {
            return Err(outside);
        }
        // A uniform translation preserves order. Check before rounding or
        // filtering so neither can conceal an overlap in the source.
        if start < previous_end {
            return Err(CaptionError::OverlapOrRegression { index });
        }
        previous_end = end;

        // Round inward on the recording-relative WebVTT clock.
        let relative = |pts: u64| pts.checked_sub(recording_us.start).ok_or(outside);
        let start_ms = relative(corrected_start)?.div_ceil(1000);
        let end_ms = relative(corrected_end)? / 1000;
        if start_ms >= end_ms {
            return Err(CaptionError::NoWholeMillisecond { index });
        }

        if cue.text.len() > MAX_CUE_BYTES {
            return Err(CaptionError::InvalidText { index });
        }
        remaining = remaining
            .checked_sub(cue.text.len())
            .ok_or(CaptionError::TrackTooLarge)?;
        if !has_caption_text(cue.text) {
            return Err(CaptionError::InvalidText { index });
        }

        while gaps.next_if(|gap| gap.end <= earliest).is_some() {}
        if gaps.peek().is_some_and(|gap| gap.start < latest) {
            continue;
        }
        write_cue(&mut output, start_ms, end_ms, cue.text)?;
    }
    Ok(output)
}

// Joiners can shape visible text but cannot supply speech on their own.
pub(super) fn has_caption_text(text: &str) -> bool {
    text.chars()
        .any(|c| !c.is_whitespace() && !forbidden_char(c))
}

fn strip(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{00ad}' | '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

struct Timestamp(u64);

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = self.0;
        write!(
            f,
            "{:02}:{:02}:{:02}.{:03}",
            ms / 3_600_000,
            ms / 60_000 % 60,
            ms / 1000 % 60,
            ms % 1000
        )
    }
}

fn write_cue(out: &mut String, start: u64, end: u64, text: &str) -> Result<(), CaptionError> {
    // Two 12-byte timestamps, the arrow and three LFs. At most five
    // output bytes per input byte (&amp;), bounded across the whole track.
    let capacity = text
        .len()
        .checked_mul(5)
        .and_then(|bytes| bytes.checked_add(32))
        .ok_or(CaptionError::TrackTooLarge)?;
    out.try_reserve(capacity)
        .map_err(|_| CaptionError::TrackTooLarge)?;
    writeln!(out, "{} --> {}", Timestamp(start), Timestamp(end))
        .map_err(|_| CaptionError::Encoding)?;

    // Keep all speech on one line. Escape even literal entity references,
    // cue tags and timing arrows so only the generated timing line is active.
    let mut space = false;
    let mut started = false;
    for c in text.chars() {
        if c.is_whitespace() {
            space = started;
            continue;
        }
        if strip(c) {
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        started = true;
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out.push_str("\n\n");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::slice::from_ref;

    fn cue(start: u64, end: u64, text: &str) -> CaptionCue<'_> {
        CaptionCue {
            start_pts_us: start,
            end_pts_us: end,
            text,
        }
    }

    #[test]
    fn relative_times_round_inward_and_keep_silence() -> Result<(), CaptionError> {
        let origin = 77;
        let end = origin + MAX_TOTAL_DURATION_US;
        let cues = [
            cue(origin, origin + 1000, "first"),
            cue(origin + 1000, origin + 2999, "second"),
            cue(origin + 3_723_003_001, end, "last"),
        ];
        assert_eq!(
            build_webvtt(origin..end, &cues, &[], 0)?,
            "WEBVTT\n\n00:00:00.000 --> 00:00:00.001\nfirst\n\n\
             00:00:00.001 --> 00:00:00.002\nsecond\n\n\
             01:02:03.004 --> 24:00:00.000\nlast\n\n"
        );
        assert_eq!(build_webvtt(0..1, &[], &[], 0)?, "WEBVTT\n\n");
        Ok(())
    }

    #[test]
    fn applies_one_signed_offset_without_accumulation() -> Result<(), CaptionError> {
        let cues = [cue(500_000, 600_000, "a"), cue(600_000, 700_000, "b")];
        for (offset, expected) in [
            (
                -500_000,
                "00:00:00.000 --> 00:00:00.100\na\n\n00:00:00.100 --> 00:00:00.200\nb\n\n",
            ),
            (
                500_000,
                "00:00:01.000 --> 00:00:01.100\na\n\n00:00:01.100 --> 00:00:01.200\nb\n\n",
            ),
        ] {
            assert_eq!(
                build_webvtt(0..1_200_000, &cues, &[], offset)?,
                format!("WEBVTT\n\n{expected}")
            );
        }
        for offset in [i64::MIN, -500_001, 500_001, i64::MAX] {
            assert_eq!(
                build_webvtt(0..1_200_000, &cues, &[], offset),
                Err(CaptionError::ExcessiveCorrection)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_bounds_on_either_clock_and_overflow() {
        for end in [0, MAX_TOTAL_DURATION_US + 1, u64::MAX] {
            assert_eq!(
                build_webvtt(0..end, &[], &[], 0),
                Err(CaptionError::InvalidRecording)
            );
        }
        let max = u64::MAX;
        for (window, start, end, offset) in [
            (10..4010, 9, 2009, 1),
            (10..4010, 2011, 4011, -1),
            (10..4010, 10, 2010, -1),
            (10..4010, 2010, 4010, 1),
            (0..4000, 0, 2000, -1),
            (max - 4000..max, max - 2000, max, 1),
        ] {
            assert_eq!(
                build_webvtt(window, &[cue(start, end, "a")], &[], offset),
                Err(CaptionError::OutsideRecording { index: 0 })
            );
        }
    }

    #[test]
    fn validates_before_redaction_or_rounding() {
        let check = |start, end| {
            let cues = [cue(2000, 4001, "hidden"), cue(start, end, "next")];
            build_webvtt(0..8000, &cues, from_ref(&(2000..4001)), 0)
        };
        for start in [0, 2000, 3000, 4000] {
            assert_eq!(
                check(start, 6000),
                Err(CaptionError::OverlapOrRegression { index: 1 })
            );
        }
        for end in [4500, 5000] {
            assert_eq!(
                check(5000, end),
                Err(CaptionError::InvalidInterval { index: 1 })
            );
        }
        assert_eq!(
            check(4001, 5999),
            Err(CaptionError::NoWholeMillisecond { index: 1 })
        );
    }

    #[test]
    fn omits_whole_cues_even_for_one_microsecond_of_contact() -> Result<(), CaptionError> {
        let cues = [
            cue(100, 2100, "before"),
            cue(2100, 6100, "hidden"),
            cue(6100, 8100, "also hidden"),
            cue(8100, 10100, "after"),
        ];
        let gaps = [2100..2101, 5100..7100, 7100..8100];
        assert_eq!(
            build_webvtt(100..10100, &cues, &gaps, 0)?,
            "WEBVTT\n\n00:00:00.000 --> 00:00:00.002\nbefore\n\n\
             00:00:00.008 --> 00:00:00.010\nafter\n\n"
        );
        let short = [cue(2000, 4001, "hidden before rounding")];
        assert_eq!(
            build_webvtt(0..5000, &short, from_ref(&(4000..4001)), 0)?,
            "WEBVTT\n\n"
        );
        Ok(())
    }

    #[test]
    fn shifting_into_out_of_or_across_a_gap_never_restores_text() -> Result<(), CaptionError> {
        for (start, offset) in [(1000, 4000), (5000, -4000)] {
            for gap in [1000..2000, 3000..3001, 5000..6000] {
                let cues = [cue(start, start + 1000, "private")];
                assert_eq!(
                    build_webvtt(0..6000, &cues, from_ref(&gap), offset)?,
                    "WEBVTT\n\n"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_gap_inventory_even_without_cues() {
        for gap in [9..20, 10..10, 90..101] {
            assert_eq!(
                build_webvtt(10..100, &[], from_ref(&gap), 0),
                Err(CaptionError::InvalidGap { index: 0 })
            );
        }
        for gap in [10..20, 39..50] {
            assert_eq!(
                build_webvtt(10..100, &[], &[20..40, gap], 0),
                Err(CaptionError::InvalidGap { index: 1 })
            );
        }
    }

    #[test]
    fn only_generated_timing_and_line_breaks_are_active() -> Result<(), CaptionError> {
        let text = " \u{feff}字幕\0\u{061c}\u{202e}\u{2069}\u{200b}\t<v A> &lrm;\r\n\
                    \nSTYLE\u{2028}NOTE\u{2029}00:00.000 --\u{200e}> 00:01.000\u{85}";
        assert_eq!(
            build_webvtt(0..1000, &[cue(0, 1000, text)], &[], 0)?,
            "WEBVTT\n\n00:00:00.000 --> 00:00:00.001\n\
             字幕 &lt;v A&gt; &amp;lrm; STYLE NOTE 00:00.000 --&gt; 00:01.000\n\n"
        );
        Ok(())
    }

    #[test]
    fn strips_soft_hyphens_but_preserves_joiners_in_visible_text() -> Result<(), CaptionError> {
        for text in [
            "\u{00ad}",
            "\u{200c}",
            "\u{200d}",
            "\u{034f}\u{2800}\u{fe0f}",
            " \u{200d}\u{00ad}\u{200c} ",
        ] {
            assert_eq!(
                build_webvtt(0..1000, &[cue(0, 1000, text)], &[], 0),
                Err(CaptionError::InvalidText { index: 0 })
            );
        }
        let text = "co\u{00ad}operate می\u{200c}روم 👩\u{200d}💻";
        let track = build_webvtt(0..1000, &[cue(0, 1000, text)], &[], 0)?;
        assert!(track.ends_with("cooperate می\u{200c}روم 👩\u{200d}💻\n\n"));
        Ok(())
    }

    #[test]
    fn enforces_raw_utf8_and_total_bytes_before_redaction() -> Result<(), CaptionError> {
        let full = "é".repeat(MAX_CUE_BYTES / 2);
        let over = format!(" {full}");
        for text in ["", "\r\n \u{202d}\u{feff}\0", &over] {
            assert_eq!(
                build_webvtt(0..1000, &[cue(0, 1000, text)], from_ref(&(0..1000)), 0),
                Err(CaptionError::InvalidText { index: 0 })
            );
        }
        let window = 0..MAX_TOTAL_DURATION_US;
        let gaps = from_ref(&window);
        let mut cues = Vec::new();
        let mut start = 0;
        for _ in 0..MAX_TOTAL_TEXT_BYTES / MAX_CUE_BYTES {
            cues.push(cue(start, start + 1000, &full));
            start += 1000;
        }
        assert_eq!(build_webvtt(window.clone(), &cues, gaps, 0)?, "WEBVTT\n\n");
        cues.push(cue(start, start + 1000, "x"));
        assert_eq!(
            build_webvtt(window.clone(), &cues, gaps, 0),
            Err(CaptionError::TrackTooLarge)
        );
        Ok(())
    }

    #[test]
    fn counts_hidden_cues_and_accepts_both_exact_limits() -> Result<(), CaptionError> {
        let mut cues = Vec::new();
        let mut end = 0;
        for _ in 0..MAX_CUES {
            cues.push(cue(end, end + 1000, "hidden"));
            end += 1000;
        }
        let mut gaps = Vec::new();
        let mut start = 0;
        for _ in 1..MAX_CONSENT_GAPS {
            gaps.push(start..start + 1000);
            start += 1000;
        }
        gaps.push(start..end);
        assert_eq!(build_webvtt(0..end, &cues, &gaps, 0)?, "WEBVTT\n\n");

        cues.push(cue(end, end + 1000, "extra"));
        assert_eq!(
            build_webvtt(0..end + 1000, &cues, from_ref(&(0..end + 1000)), 0),
            Err(CaptionError::TooManyCues)
        );
        gaps.push(end..end + 1000);
        assert_eq!(
            build_webvtt(0..end + 1000, &[], &gaps, 0),
            Err(CaptionError::TooManyGaps)
        );
        Ok(())
    }
}
