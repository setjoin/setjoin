//! Export authorized chapters for one recording. Supply the complete current
//! consent gaps on the same clock and recheck access and consent at delivery.
//! This in-memory projection grants no access to the recording or slides.
#![forbid(unsafe_code)]

use crate::chapter_marker_index::{Chapter, MAX_CHAPTER_MARKERS, MAX_TITLE_BYTES};
use crate::dvr_seek_window::MAX_CONSENT_GAPS;
use crate::hls_segment_manifest::MAX_TOTAL_DURATION_US;
use std::collections::HashSet;
use std::fmt::{self, Write};
use std::ops::Range;

/// Includes the header, framing and all escapes in the selected format.
pub const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    WebVtt,
    /// Array of objects with recording-relative start_us, end_us and title.
    Json,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportError {
    InvalidRecording,
    TooManyGaps,
    InvalidGap { index: usize },
    TooManyChapters,
    InvalidMarker { index: usize },
    InvalidInterval { index: usize },
    OutsideRecording { index: usize },
    OverlapOrRegression { index: usize },
    NoWholeMillisecond { index: usize },
    InvalidTitle { index: usize },
    Capacity,
}

/// All input ranges are half-open microseconds. Use `0..duration_us` with
/// recording-relative `ChapterMarkerIndex::chapters()`. For absolute PTS,
/// supply the recording, chapters and withdrawal windows in absolute PTS.
///
/// Reject invalid or unordered inputs, even when masked. Omit whole chapters
/// on any overlap without extending their neighbors. Only times and plain
/// titles leave this boundary. WebVTT rounds inward to whole milliseconds.
pub fn build_chapter_export(
    recording_us: Range<u64>,
    chapters: &[Chapter<'_>],
    consent_gaps: &[Range<u64>],
    format: ExportFormat,
) -> Result<String, ExportError> {
    let duration = recording_us
        .end
        .checked_sub(recording_us.start)
        .ok_or(ExportError::InvalidRecording)?;
    if !(1..=MAX_TOTAL_DURATION_US).contains(&duration) {
        return Err(ExportError::InvalidRecording);
    }
    if chapters.len() > MAX_CHAPTER_MARKERS {
        return Err(ExportError::TooManyChapters);
    }
    if consent_gaps.len() > MAX_CONSENT_GAPS {
        return Err(ExportError::TooManyGaps);
    }
    let mut cursor = recording_us.start;
    for (index, gap) in consent_gaps.iter().enumerate() {
        if gap.is_empty() || gap.start < cursor || gap.end > recording_us.end {
            return Err(ExportError::InvalidGap { index });
        }
        cursor = gap.end;
    }

    let mut ids = HashSet::new();
    ids.try_reserve(chapters.len())
        .map_err(|_| ExportError::Capacity)?;
    let mut out = Output(String::new());
    out.write_str(match format {
        ExportFormat::WebVtt => "WEBVTT\n\n",
        ExportFormat::Json => "[",
    })?;
    let mut gaps = consent_gaps.iter().peekable();
    let mut previous_end = recording_us.start;
    let mut separator = "";
    for (index, chapter) in chapters.iter().enumerate() {
        let start = chapter.start_pts_us;
        let end = chapter.end_pts_us;
        if start >= end {
            return Err(ExportError::InvalidInterval { index });
        }
        let outside = ExportError::OutsideRecording { index };
        if start < recording_us.start || end > recording_us.end {
            return Err(outside);
        }
        if start < previous_end {
            return Err(ExportError::OverlapOrRegression { index });
        }
        previous_end = end;
        if chapter.marker_id == 0 || !ids.insert(chapter.marker_id) || chapter.slide_id == Some(0) {
            return Err(ExportError::InvalidMarker { index });
        }
        if chapter.title.len() > MAX_TITLE_BYTES || !title_chars(chapter.title).any(|c| c != ' ') {
            return Err(ExportError::InvalidTitle { index });
        }

        // Compare original microseconds. Even contact lost to rounding masks
        // the whole title, and one gap can cover several chapters.
        while gaps.next_if(|gap| gap.end <= start).is_some() {}
        let masked = gaps.peek().is_some_and(|gap| gap.start < end);
        let start_us = start.checked_sub(recording_us.start).ok_or(outside)?;
        let end_us = end.checked_sub(recording_us.start).ok_or(outside)?;
        match format {
            ExportFormat::WebVtt => {
                let start_ms = start_us.div_ceil(1000);
                let end_ms = end_us / 1000;
                if start_ms >= end_ms {
                    return Err(ExportError::NoWholeMillisecond { index });
                }
                if !masked {
                    writeln!(out, "{} --> {}", Timestamp(start_ms), Timestamp(end_ms))?;
                    write_title(&mut out, chapter.title, format)?;
                    out.write_str("\n\n")?;
                }
            }
            ExportFormat::Json if !masked => {
                write!(
                    out,
                    "{separator}{{\"start_us\":{start_us},\"end_us\":{end_us},\"title\":\""
                )?;
                write_title(&mut out, chapter.title, format)?;
                out.write_str("\"}")?;
                separator = ",";
            }
            ExportFormat::Json => {}
        }
    }
    if format == ExportFormat::Json {
        out.write_str("]")?;
    }
    Ok(out.0)
}

// Normalize line breaks and other whitespace before checking for empty titles.
fn title_chars(raw: &str) -> impl Iterator<Item = char> + '_ {
    raw.chars().filter_map(|c| {
        if c.is_whitespace() {
            Some(' ')
        } else if c.is_control()
            || matches!(c, '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
                | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        {
            None
        } else {
            Some(c)
        }
    })
}

fn write_title(out: &mut Output, raw: &str, format: ExportFormat) -> fmt::Result {
    let mut started = false;
    let mut space = false;
    for c in title_chars(raw) {
        if c == ' ' {
            space = started;
            continue;
        }
        if space {
            out.write_char(' ')?;
            space = false;
        }
        started = true;
        match (format, c) {
            (ExportFormat::WebVtt, '&') => out.write_str("&amp;")?,
            (ExportFormat::WebVtt, '<') => out.write_str("&lt;")?,
            (ExportFormat::WebVtt, '>') => out.write_str("&gt;")?,
            (ExportFormat::Json, '"') => out.write_str("\\\"")?,
            (ExportFormat::Json, '\\') => out.write_str("\\\\")?,
            (ExportFormat::Json, '&') => out.write_str("\\u0026")?,
            (ExportFormat::Json, '<') => out.write_str("\\u003c")?,
            (ExportFormat::Json, '>') => out.write_str("\\u003e")?,
            _ => out.write_char(c)?,
        }
    }
    Ok(())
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

// All writes, including formatted timestamps and JSON framing, pass through
// this limit. Never return a truncated cue or a partial document.
struct Output(String);

impl Write for Output {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self
            .0
            .len()
            .checked_add(text.len())
            .is_none_or(|n| n > MAX_OUTPUT_BYTES)
        {
            return Err(fmt::Error);
        }
        self.0.try_reserve(text.len()).map_err(|_| fmt::Error)?;
        self.0.push_str(text);
        Ok(())
    }
}

impl From<fmt::Error> for ExportError {
    fn from(_: fmt::Error) -> Self {
        Self::Capacity
    }
}

#[cfg(test)]
mod tests {
    use super::ExportFormat::{Json, WebVtt};
    use super::*;
    use crate::chapter_marker_index::{build_chapter_marker_index, ChapterMarker};
    use crate::transcript_retention_plan::Consent;
    use std::slice::from_ref;

    fn chapter(id: u64, start: u64, end: u64, title: &str) -> Chapter<'_> {
        Chapter {
            marker_id: id,
            start_pts_us: start,
            end_pts_us: end,
            title,
            slide_id: None,
        }
    }

    #[test]
    fn preserves_index_gaps_and_masks_whole_chapters_before_rounding() -> Result<(), ExportError> {
        let marker = |marker_id, start_pts_us, title, consent| ChapterMarker {
            marker_id,
            start_pts_us,
            title,
            consent,
            slide_id: None,
        };
        let markers = [
            marker(1, 0, "before", Consent::Granted),
            marker(2, 2000, "withdrawn", Consent::Withdrawn),
            marker(3, 4000, "private", Consent::Granted),
            marker(4, 6001, "also private", Consent::Granted),
            marker(5, 9000, "after", Consent::Granted),
        ];
        let index = build_chapter_marker_index(11000, &markers, None).unwrap();
        let gaps = [2000..4000, 6000..7000, 7000..9000];
        assert_eq!(
            build_chapter_export(0..11000, index.chapters(), &gaps, WebVtt)?,
            "WEBVTT\n\n00:00:00.000 --> 00:00:00.002\nbefore\n\n\
             00:00:00.009 --> 00:00:00.011\nafter\n\n"
        );
        assert_eq!(
            build_chapter_export(0..11000, index.chapters(), &gaps, Json)?,
            r#"[{"start_us":0,"end_us":2000,"title":"before"},{"start_us":9000,"end_us":11000,"title":"after"}]"#
        );
        Ok(())
    }

    #[test]
    fn a_single_interior_microsecond_masks_the_entire_chapter() -> Result<(), ExportError> {
        let chapters = [chapter(1, 2300, 8300, "private")];
        let gap = 4500..4501;
        for (format, empty) in [(WebVtt, "WEBVTT\n\n"), (Json, "[]")] {
            assert_eq!(
                build_chapter_export(2300..8300, &chapters, from_ref(&gap), format)?,
                empty
            );
            assert_eq!(build_chapter_export(2300..8300, &[], &[], format)?, empty);
        }
        Ok(())
    }

    #[test]
    fn keeps_only_generated_timing_lines_and_escapes_json() -> Result<(), ExportError> {
        let raw = " \u{feff}简介\0\u{061c}\u{200b}\u{202e}\u{2069}\t<v A> &lrm;\r\n\
                   \nSTYLE\u{2028}NOTE\u{2029}00:00.000 --\u{200e}> 00:01.000\u{85}\"\\ ";
        let chapters = [chapter(1, 0, 1000, raw)];
        assert_eq!(
            build_chapter_export(0..1000, &chapters, &[], WebVtt)?,
            "WEBVTT\n\n00:00:00.000 --> 00:00:00.001\n\
             简介 &lt;v A&gt; &amp;lrm; STYLE NOTE 00:00.000 --&gt; 00:01.000 \"\\\n\n"
        );
        assert_eq!(
            build_chapter_export(0..1000, &chapters, &[], Json)?,
            r#"[{"start_us":0,"end_us":1000,"title":"简介 \u003cv A\u003e \u0026lrm; STYLE NOTE 00:00.000 --\u003e 00:01.000 \"\\"}]"#
        );
        Ok(())
    }

    #[test]
    fn translates_large_pts_and_rounds_only_webvtt_inward() -> Result<(), ExportError> {
        let origin = u64::MAX - MAX_TOTAL_DURATION_US;
        let recording = origin..u64::MAX;
        let chapters = [chapter(1, origin + 3_723_003_001, u64::MAX, "last")];
        assert_eq!(
            build_chapter_export(recording.clone(), &chapters, &[], WebVtt)?,
            "WEBVTT\n\n01:02:03.004 --> 24:00:00.000\nlast\n\n"
        );
        let tiny = [chapter(1, origin + 1, origin + 1999, "short")];
        assert_eq!(
            build_chapter_export(recording.clone(), &tiny, &[], WebVtt),
            Err(ExportError::NoWholeMillisecond { index: 0 })
        );
        assert_eq!(
            build_chapter_export(recording, &tiny, &[], Json)?,
            r#"[{"start_us":1,"end_us":1999,"title":"short"}]"#
        );
        Ok(())
    }

    #[test]
    fn validates_scope_and_every_gap_even_with_no_chapters() {
        for end in [0, MAX_TOTAL_DURATION_US + 1, u64::MAX] {
            assert_eq!(
                build_chapter_export(0..end, &[], &[], Json),
                Err(ExportError::InvalidRecording)
            );
        }
        for gap in [9..20, 10..10, 90..101] {
            assert_eq!(
                build_chapter_export(10..100, &[], from_ref(&gap), WebVtt),
                Err(ExportError::InvalidGap { index: 0 })
            );
        }
        for gap in [10..20, 39..50] {
            assert_eq!(
                build_chapter_export(10..100, &[], &[20..40, gap], Json),
                Err(ExportError::InvalidGap { index: 1 })
            );
        }
        let gaps = vec![0..1; MAX_CONSENT_GAPS + 1];
        assert_eq!(
            build_chapter_export(0..1, &[], &gaps, Json),
            Err(ExportError::TooManyGaps)
        );
    }

    #[test]
    fn cannot_hide_invalid_chapters_under_a_mask() {
        let recording = 10..8010;
        let check = |last| {
            let chapters = [chapter(1, 2010, 4010, "first"), last];
            build_chapter_export(recording.clone(), &chapters, from_ref(&recording), WebVtt)
        };
        for (start, end) in [(9, 2009), (6010, 8011), (6010, u64::MAX)] {
            assert_eq!(
                check(chapter(2, start, end, "outside")),
                Err(ExportError::OutsideRecording { index: 1 })
            );
        }
        for start in [10, 2010, 4009] {
            assert_eq!(
                check(chapter(2, start, 6010, "overlap")),
                Err(ExportError::OverlapOrRegression { index: 1 })
            );
        }
        for end in [5000, 6010] {
            assert_eq!(
                check(chapter(2, 6010, end, "invalid")),
                Err(ExportError::InvalidInterval { index: 1 })
            );
        }
        for id in [0, 1] {
            assert_eq!(
                check(chapter(id, 4010, 6010, "invalid")),
                Err(ExportError::InvalidMarker { index: 1 })
            );
        }
        let full = "é".repeat(MAX_TITLE_BYTES / 2);
        assert_eq!(
            check(chapter(2, 4010, 6010, &full)).as_deref(),
            Ok("WEBVTT\n\n")
        );
        let oversized = format!(" {full}");
        for title in ["", " \r\n\0\u{2029}\u{2066}", &oversized] {
            assert_eq!(
                check(chapter(2, 4010, 6010, title)),
                Err(ExportError::InvalidTitle { index: 1 })
            );
        }
    }

    #[test]
    fn bounds_encoded_bytes_and_counts_hidden_inputs() -> Result<(), ExportError> {
        let title = "&".repeat(MAX_TITLE_BYTES);
        let mut chapters = Vec::new();
        let mut end = 0;
        for id in 1..=MAX_CHAPTER_MARKERS {
            chapters.push(chapter(id as u64, end, end + 1000, &title));
            end += 1000;
        }
        let recording = 0..end;
        for (format, empty) in [(WebVtt, "WEBVTT\n\n"), (Json, "[]")] {
            assert_eq!(
                build_chapter_export(recording.clone(), &chapters, &[], format),
                Err(ExportError::Capacity)
            );
            assert_eq!(
                build_chapter_export(recording.clone(), &chapters, from_ref(&recording), format)?,
                empty
            );
        }
        chapters.push(chapter(u64::MAX, end, end + 1000, "extra"));
        assert_eq!(
            build_chapter_export(0..end + 1000, &chapters, &[], Json),
            Err(ExportError::TooManyChapters)
        );

        let mut output = Output("a".repeat(MAX_OUTPUT_BYTES - 2));
        assert!(output.write_char('é').is_ok());
        assert!(output.write_char(']').is_err());
        assert_eq!(output.0.len(), MAX_OUTPUT_BYTES);
        Ok(())
    }
}
