//! Plain-text, slide-local captions. No styling, positioning or live services.
use super::MAX_SLIDE_MS;

pub const MAX_CUES: usize = 1024;
pub const MAX_TRACK_BYTES: usize = 256 * 1024;
pub const MAX_CUE_BYTES: usize = 4096;
pub const MAX_CHARS_PER_SECOND: u32 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptionFormat {
    WebVtt,
    Srt,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cue {
    pub start_ms: u32,
    pub end_ms: u32,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptionImport {
    pub cues: Vec<Cue>,
    /// One-based cue numbers whose WebVTT positioning cannot be rendered or re-exported.
    pub unsupported_positioning: Vec<usize>,
}

/// Cue numbers in diagnostics are one-based.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptionError {
    TooLarge,
    InvalidHeader,
    Syntax(usize),
    InvalidTime(usize),
    Overlap(usize),
    Empty(usize),
    Missing,
    ReadingRate(usize),
    InvalidLanguage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackKind {
    ClosedCaptions,
    Subtitles,
}

impl TrackKind {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::ClosedCaptions => "ClosedCaptions",
            Self::Subtitles => "Subtitles",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptionTrack {
    pub kind: TrackKind,
    pub language: String,
    pub cues: Vec<Cue>,
}

impl CaptionTrack {
    /// Return the bounded text size for aggregate export budgeting.
    pub(super) fn check(&self, duration_ms: u32) -> Result<usize, CaptionError> {
        let mut parts = self.language.split('-');
        let Some(primary) = parts.next() else {
            return Err(CaptionError::InvalidLanguage);
        };
        let is_private_use = primary.eq_ignore_ascii_case("x");
        let valid_primary = is_private_use
            || ((2..=3).contains(&primary.len())
                && primary.bytes().all(|b| b.is_ascii_alphabetic()));
        let mut subtags = 0usize;
        if self.language.len() > 35
            || !valid_primary
            || parts.any(|part| {
                subtags += 1;
                !(1..=8).contains(&part.len()) || !part.bytes().all(|b| b.is_ascii_alphanumeric())
            })
            || (is_private_use && subtags == 0)
        {
            return Err(CaptionError::InvalidLanguage);
        }
        let bytes = validate(&self.cues, duration_ms)?;
        for (i, cue) in self.cues.iter().enumerate() {
            let chars = cue.text.chars().filter(|c| *c != '\n').count() as u32;
            if chars * 1000 > MAX_CHARS_PER_SECOND * (cue.end_ms - cue.start_ms) {
                return Err(CaptionError::ReadingRate(i + 1));
            }
        }
        Ok(bytes)
    }
}

fn escape_webvtt(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_webvtt(line: &str) -> Option<String> {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while !rest.is_empty() {
        let mut chars = rest.char_indices();
        let Some((idx, ch)) = chars.find(|&(_, c)| matches!(c, '<' | '>' | '&')) else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..idx]);
        if ch == '<' || ch == '>' {
            return None;
        }
        let after_amp = &rest[idx + 1..];
        let semi = after_amp.find(';')?;
        let entity = &after_amp[..semi];
        let decoded = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "lrm" => '\u{200e}',
            "rlm" => '\u{200f}',
            "nbsp" => '\u{00a0}',
            _ => return None,
        };
        out.push(decoded);
        rest = &after_amp[semi + 1..];
    }
    Some(out)
}

fn valid_webvtt_settings(settings: &str) -> bool {
    fn digits(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    }

    fn percentage(value: &str) -> bool {
        let Some(number) = value.strip_suffix('%') else {
            return false;
        };
        let (whole, fraction) = number.split_once('.').unwrap_or((number, "0"));
        digits(whole)
            && digits(fraction)
            && match whole.parse::<u8>() {
                Ok(0..=99) => true,
                Ok(100) => fraction.bytes().all(|b| b == b'0'),
                _ => false,
            }
    }

    let mut seen = Vec::new();
    for field in settings.split([' ', '\t']).filter(|s| !s.is_empty()) {
        let Some((name, value)) = field.split_once(':') else {
            return false;
        };
        let (offset, alignment) = match value.split_once(',') {
            Some((offset, alignment)) => (offset, Some(alignment)),
            None => (value, None),
        };
        let valid = match name {
            "line" => {
                matches!(alignment, None | Some("start" | "center" | "end"))
                    && (offset == "auto"
                        || digits(offset.strip_prefix('-').unwrap_or(offset))
                        || percentage(offset))
            }
            "position" => {
                matches!(
                    alignment,
                    None | Some("line-left" | "center" | "line-right" | "auto")
                ) && percentage(offset)
            }
            "size" => percentage(value),
            "align" => matches!(value, "start" | "center" | "end" | "left" | "right"),
            "vertical" => matches!(value, "rl" | "lr"),
            _ => false,
        };
        if !valid || seen.contains(&name) {
            return false;
        }
        seen.push(name);
    }
    !seen.is_empty()
}

fn validate(cues: &[Cue], duration_ms: u32) -> Result<usize, CaptionError> {
    if cues.is_empty() {
        return Err(CaptionError::Missing);
    }
    if cues.len() > MAX_CUES {
        return Err(CaptionError::TooLarge);
    }
    let mut previous_end = 0;
    let mut bytes = 0;
    for (i, cue) in cues.iter().enumerate() {
        let number = i + 1;
        if cue.text.len() > MAX_CUE_BYTES {
            return Err(CaptionError::TooLarge);
        }
        bytes += cue.text.len();
        if bytes > MAX_TRACK_BYTES {
            return Err(CaptionError::TooLarge);
        }
        if cue.start_ms >= cue.end_ms || cue.end_ms > duration_ms {
            return Err(CaptionError::InvalidTime(number));
        }
        if cue.start_ms < previous_end {
            return Err(CaptionError::Overlap(number));
        }
        previous_end = cue.end_ms;
        if cue.text.trim().is_empty() {
            return Err(CaptionError::Empty(number));
        }
        if cue.text.contains(['\r', '\0'])
            || cue.text.contains("-->")
            || cue.text.split('\n').any(|line| line.trim().is_empty())
        {
            return Err(CaptionError::Syntax(number));
        }
    }
    Ok(bytes)
}

impl CaptionFormat {
    fn separator(self) -> char {
        match self {
            Self::WebVtt => '.',
            Self::Srt => ',',
        }
    }

    fn time(self, input: &str) -> Option<u32> {
        fn digits(input: &str, width: usize) -> Option<u32> {
            if input.len() != width || !input.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            input.parse().ok()
        }

        let (clock, fraction) = input.split_once(self.separator())?;
        let mut parts = clock.rsplit(':');
        let seconds = digits(parts.next()?, 2)?;
        let minutes = digits(parts.next()?, 2)?;
        let hours = match parts.next() {
            None if self == Self::WebVtt => 0,
            field => digits(field?, 2)?,
        };
        if parts.next().is_some() || minutes >= 60 || seconds >= 60 {
            return None;
        }
        Some(((hours * 60 + minutes) * 60 + seconds) * 1000 + digits(fraction, 3)?)
    }

    fn timestamp(self, ms: u32) -> String {
        format!(
            "{:02}:{:02}:{:02}{}{:03}",
            ms / 3_600_000,
            ms / 60_000 % 60,
            ms / 1000 % 60,
            self.separator(),
            ms % 1000
        )
    }

    /// Accept UTF-8 with optional BOM, LF or CRLF and optional WebVTT cue IDs.
    /// IDs are not retained. SRT sequence numbers must start at one.
    /// WebVTT positioning is unsupported and discarded. Use
    /// [Self::parse_with_report] to identify affected cues.
    pub fn parse(self, input: &str) -> Result<Vec<Cue>, CaptionError> {
        Ok(self.parse_with_report(input)?.cues)
    }

    /// Import plain text and timing, reporting unsupported WebVTT positioning once per cue.
    pub fn parse_with_report(self, input: &str) -> Result<CaptionImport, CaptionError> {
        if input.len() > MAX_TRACK_BYTES {
            return Err(CaptionError::TooLarge);
        }
        let mut lines = input.strip_prefix('\u{feff}').unwrap_or(input).lines();
        if self == Self::WebVtt && (lines.next() != Some("WEBVTT") || lines.next() != Some("")) {
            return Err(CaptionError::InvalidHeader);
        }
        let mut cues = Vec::new();
        let mut unsupported_positioning = Vec::new();
        while let Some(first) = lines.next() {
            if first.is_empty() {
                continue;
            }
            if cues.len() == MAX_CUES {
                return Err(CaptionError::TooLarge);
            }
            let n = cues.len() + 1;
            let syntax = CaptionError::Syntax(n);
            let timing = match self {
                Self::Srt if first != n.to_string() => return Err(syntax),
                Self::WebVtt if first.contains("-->") => first,
                Self::WebVtt
                    if first.contains(['\r', '\0'])
                        || matches!(
                            first.split_ascii_whitespace().next(),
                            None | Some("NOTE" | "STYLE" | "REGION")
                        ) =>
                {
                    return Err(syntax);
                }
                _ => lines.next().ok_or(syntax)?,
            };
            let (start, end) = timing.split_once("-->").ok_or(syntax)?;
            if !start.ends_with([' ', '\t']) || !end.starts_with([' ', '\t']) {
                return Err(syntax);
            }
            let start_ms = self
                .time(start.trim_end_matches([' ', '\t']))
                .ok_or(syntax)?;
            let end = end.trim_start_matches([' ', '\t']);
            let end_ms = match (self, end.split_once([' ', '\t'])) {
                (Self::WebVtt, Some((timestamp, settings))) => {
                    let end_ms = self.time(timestamp).ok_or(syntax)?;
                    // Only discard settings on a well-formed WebVTT interval.
                    if start_ms >= end_ms || !valid_webvtt_settings(settings) {
                        return Err(syntax);
                    }
                    unsupported_positioning.push(n);
                    end_ms
                }
                _ => self.time(end).ok_or(syntax)?,
            };
            let mut text = String::new();
            for line in lines.by_ref() {
                if line.is_empty() {
                    break;
                }
                if !text.is_empty() {
                    text.push('\n');
                }
                if self == Self::WebVtt {
                    let decoded = unescape_webvtt(line).ok_or(syntax)?;
                    text.push_str(&decoded);
                } else {
                    text.push_str(line);
                }
            }
            cues.push(Cue {
                start_ms,
                end_ms,
                text,
            });
        }
        validate(&cues, MAX_SLIDE_MS)?;
        Ok(CaptionImport {
            cues,
            unsupported_positioning,
        })
    }

    /// Canonical UTF-8, LF, millisecond precision. Rate is checked at export.
    pub fn format(self, cues: &[Cue]) -> Result<String, CaptionError> {
        validate(cues, MAX_SLIDE_MS)?;
        let mut output = match self {
            Self::WebVtt => String::from("WEBVTT\n\n"),
            Self::Srt => String::new(),
        };
        for (i, cue) in cues.iter().enumerate() {
            if self == Self::Srt {
                output.push_str(&format!("{}\n", i + 1));
            }
            let rendered = if self == Self::WebVtt {
                escape_webvtt(&cue.text)
            } else {
                cue.text.clone()
            };
            output.push_str(&format!(
                "{} --> {}\n{}\n\n",
                self.timestamp(cue.start_ms),
                self.timestamp(cue.end_ms),
                rendered
            ));
            if output.len() > MAX_TRACK_BYTES {
                return Err(CaptionError::TooLarge);
            }
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::{CaptionError, CaptionFormat::*, Cue};

    #[test]
    fn webvtt_reports_positioning_and_keeps_adjacent_cues() {
        let input = concat!(
            "WEBVTT\n\n00:00:01.000 --> 00:00:03.000 line:10%\nA &amp; B\n\n",
            "00:03.000 --> 00:04.000\nNext\n\n",
            "last\n00:04.000 --> 00:05.500\tposition:25.5%,line-left  align:start line:-1,end\nEnd",
        );
        let report = WebVtt.parse_with_report(input).unwrap();
        assert_eq!(report.unsupported_positioning, [1, 3]);
        assert_eq!(
            report.cues[0],
            Cue {
                start_ms: 1000,
                end_ms: 3000,
                text: "A & B".into(),
            }
        );
        let plain = concat!(
            "WEBVTT\n\n00:00:01.000 --> 00:00:03.000\nA &amp; B\n\n",
            "00:00:03.000 --> 00:00:04.000\nNext\n\n",
            "00:00:04.000 --> 00:00:05.500\nEnd\n\n",
        );
        assert_eq!(WebVtt.parse(input).unwrap(), report.cues);
        assert_eq!(WebVtt.format(&report.cues).unwrap(), plain);
    }

    #[test]
    fn positioning_does_not_hide_malformed_timing_or_overlap() {
        for end in [
            "00:02.00 line:10%",
            "00:02.000line:10%",
            "00:02.000 line:100.01%",
            "00:02.000 line:10% line:20%",
            "00:02.000 line:10% junk",
            "00:02.000 line:10%\0",
            "00:02.000 --> 00:03.000",
        ] {
            let input = format!("WEBVTT\n\n00:01.000 --> {end}\nText");
            assert_eq!(WebVtt.parse(&input), Err(CaptionError::Syntax(1)), "{end}");
        }
        let overlap = "WEBVTT\n\n00:00.000 --> 00:02.000\nA\n\n00:01.000 --> 00:03.000 line:10%\nB";
        assert_eq!(WebVtt.parse(overlap), Err(CaptionError::Overlap(2)));
        assert_eq!(
            Srt.parse("1\n00:00:01,000 --> 00:00:03,000 line:10%\nText"),
            Err(CaptionError::Syntax(1))
        );
    }
}
