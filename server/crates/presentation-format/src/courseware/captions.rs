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
        if self.language.len() > 35
            || self.language.split('-').any(|part| {
                !(1..=8).contains(&part.len()) || !part.bytes().all(|b| b.is_ascii_alphanumeric())
            })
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
    pub fn parse(self, input: &str) -> Result<Vec<Cue>, CaptionError> {
        if input.len() > MAX_TRACK_BYTES {
            return Err(CaptionError::TooLarge);
        }
        let mut lines = input.strip_prefix('\u{feff}').unwrap_or(input).lines();
        if self == Self::WebVtt && (lines.next() != Some("WEBVTT") || lines.next() != Some("")) {
            return Err(CaptionError::InvalidHeader);
        }
        let mut cues = Vec::new();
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
            let end_ms = self
                .time(end.trim_start_matches([' ', '\t']))
                .ok_or(syntax)?;
            let mut text = String::new();
            for line in lines.by_ref() {
                if line.is_empty() {
                    break;
                }
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(line);
            }
            cues.push(Cue {
                start_ms,
                end_ms,
                text,
            });
        }
        validate(&cues, MAX_SLIDE_MS)?;
        Ok(cues)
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
            output.push_str(&format!(
                "{} --> {}\n{}\n\n",
                self.timestamp(cue.start_ms),
                self.timestamp(cue.end_ms),
                cue.text
            ));
            if output.len() > MAX_TRACK_BYTES {
                return Err(CaptionError::TooLarge);
            }
        }
        Ok(output)
    }
}
