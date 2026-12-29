//! Validate one complete transcript in input order without copying or repairing it.
//! The caller supplies authenticated scope and current recording facts. Passing
//! this check grants no access and does not replace consent or export checks.
#![forbid(unsafe_code)]

pub use crate::caption_sync_guard::{MAX_CUES, MAX_CUE_BYTES, MAX_TOTAL_TEXT_BYTES};
use crate::hls_segment_manifest::MAX_TOTAL_DURATION_US;
use setjoin_contracts::ids::RecordingId;

pub const MAX_DURATION_MS: i64 = (MAX_TOTAL_DURATION_US / 1_000) as i64;
/// Limit even a trusted policy to half a second of simultaneous speech.
pub const MAX_OVERLAP_MS: i64 = 500;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CueScope {
    pub tenant_id: i64,
    pub recording_id: RecordingId,
}

/// Trusted recording metadata and overlap allowance, independent of cue input.
#[derive(Clone, Copy)]
pub struct CuePolicy {
    pub scope: CueScope,
    pub duration_ms: i64,
    /// Use zero for tracks that require disjoint intervals.
    pub max_overlap_ms: i64,
}

#[derive(Clone, Copy)]
pub struct TranscriptCue<'a> {
    pub scope: CueScope,
    pub start_ms: i64,
    pub end_ms: i64,
    pub text: &'a str,
}

/// Diagnostics may identify the zero-based input position, never the speech.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CueError {
    InvalidScope,
    InvalidDuration,
    InvalidOverlapLimit,
    TooManyCues,
    InvalidInterval { index: usize },
    StartRegression { index: usize },
    ExcessiveOverlap { index: usize },
    CueTooLarge { index: usize },
    TranscriptTooLarge,
    InvalidText { index: usize },
}

/// Times are recording-relative. Starts are nondecreasing and each interval
/// must have positive length. Touching endpoints do not overlap. Silence is
/// valid, including an empty track, after scope and policy validation.
pub fn validate_transcript_cues(
    scope: CueScope,
    policy: CuePolicy,
    cues: &[TranscriptCue<'_>],
) -> Result<(), CueError> {
    if scope.tenant_id <= 0 || policy.scope != scope {
        return Err(CueError::InvalidScope);
    }
    if !(1..=MAX_DURATION_MS).contains(&policy.duration_ms) {
        return Err(CueError::InvalidDuration);
    }
    if !(0..=MAX_OVERLAP_MS.min(policy.duration_ms)).contains(&policy.max_overlap_ms) {
        return Err(CueError::InvalidOverlapLimit);
    }
    if cues.len() > MAX_CUES {
        return Err(CueError::TooManyCues);
    }

    let mut previous_start = 0;
    let mut latest_end = 0;
    let mut remaining = MAX_TOTAL_TEXT_BYTES;
    for (index, cue) in cues.iter().enumerate() {
        if cue.scope != scope {
            return Err(CueError::InvalidScope);
        }
        let start = cue.start_ms;
        let end = cue.end_ms;
        if start < 0 || start >= end || end > policy.duration_ms {
            return Err(CueError::InvalidInterval { index });
        }
        if start < previous_start {
            return Err(CueError::StartRegression { index });
        }
        // All earlier cues began by this start. The furthest end gives the
        // largest intersection, even across intervening shorter cues.
        if start < latest_end {
            let overlap = end
                .min(latest_end)
                .checked_sub(start)
                .ok_or(CueError::InvalidInterval { index })?;
            if overlap > policy.max_overlap_ms {
                return Err(CueError::ExcessiveOverlap { index });
            }
        }
        if cue.text.len() > MAX_CUE_BYTES {
            return Err(CueError::CueTooLarge { index });
        }
        remaining = remaining
            .checked_sub(cue.text.len())
            .ok_or(CueError::TranscriptTooLarge)?;
        if cue.text.trim().is_empty() || cue.text.chars().any(forbidden_char) {
            return Err(CueError::InvalidText { index });
        }
        previous_start = start;
        latest_end = latest_end.max(end);
    }
    Ok(())
}

// Check the original body, including its edges. Reject Unicode format and
// bidi controls, line separators, default ignorables and blank fillers.
pub(super) fn forbidden_char(c: char) -> bool {
    (c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> CuePolicy {
        CuePolicy {
            scope: CueScope {
                tenant_id: 1,
                recording_id: RecordingId::new(2).unwrap(),
            },
            duration_ms: MAX_DURATION_MS,
            max_overlap_ms: 0,
        }
    }

    fn cue(start_ms: i64, end_ms: i64, text: &str) -> TranscriptCue<'_> {
        TranscriptCue {
            scope: policy().scope,
            start_ms,
            end_ms,
            text,
        }
    }

    #[test]
    fn checks_authenticated_scope_against_policy_and_each_row() {
        let p = policy();
        let denied = Err(CueError::InvalidScope);
        for tenant_id in [i64::MIN, -1, 0] {
            let scope = CueScope {
                tenant_id,
                ..p.scope
            };
            assert_eq!(
                validate_transcript_cues(scope, CuePolicy { scope, ..p }, &[]),
                denied
            );
        }
        for scope in [
            CueScope {
                tenant_id: 3,
                ..p.scope
            },
            CueScope {
                recording_id: RecordingId::new(3).unwrap(),
                ..p.scope
            },
        ] {
            assert_eq!(validate_transcript_cues(scope, p, &[]), denied);
            let foreign = TranscriptCue {
                scope,
                ..cue(-1, 1, "")
            };
            assert_eq!(
                validate_transcript_cues(p.scope, p, &[cue(0, 1, "a"), foreign]),
                denied
            );
        }
    }

    #[test]
    fn validates_policy_even_for_silence() {
        let p = policy();
        let check = |policy| validate_transcript_cues(p.scope, policy, &[]);
        assert_eq!(check(p), Ok(()));
        for duration_ms in [i64::MIN, -1, 0, MAX_DURATION_MS + 1, i64::MAX] {
            assert_eq!(
                check(CuePolicy { duration_ms, ..p }),
                Err(CueError::InvalidDuration)
            );
        }
        for max_overlap_ms in [i64::MIN, -1, MAX_OVERLAP_MS + 1, i64::MAX] {
            assert_eq!(
                check(CuePolicy {
                    max_overlap_ms,
                    ..p
                }),
                Err(CueError::InvalidOverlapLimit)
            );
        }
        assert_eq!(
            check(CuePolicy {
                duration_ms: 1,
                max_overlap_ms: 2,
                ..p
            }),
            Err(CueError::InvalidOverlapLimit)
        );
    }

    #[test]
    fn accepts_touching_cues_gaps_and_multiline_speech_through_the_last_ms() {
        let p = policy();
        let cues = [
            cue(0, 1, "\t字幕\r\nمرحبا\ncafé\r"),
            cue(1, 2, "next"),
            cue(MAX_DURATION_MS - 1, MAX_DURATION_MS, "end"),
        ];
        assert_eq!(validate_transcript_cues(p.scope, p, &cues), Ok(()));
    }

    #[test]
    fn rejects_invalid_intervals_without_clipping_or_wrapping() {
        let p = CuePolicy {
            duration_ms: 10,
            ..policy()
        };
        for (start, end) in [
            (i64::MIN, i64::MAX),
            (-1, 1),
            (0, -1),
            (2, 2),
            (5, 4),
            (9, 11),
            (10, 11),
            (1, i64::MAX),
        ] {
            assert_eq!(
                validate_transcript_cues(p.scope, p, &[cue(start, end, "x")]),
                Err(CueError::InvalidInterval { index: 0 })
            );
        }
    }

    #[test]
    fn enforces_start_order_independently_of_overlap_tolerance() {
        let mut p = policy();
        let check = |p: CuePolicy, start| {
            validate_transcript_cues(p.scope, p, &[cue(10, 510, "a"), cue(start, 600, "b")])
        };
        assert_eq!(check(p, 509), Err(CueError::ExcessiveOverlap { index: 1 }));
        p.max_overlap_ms = MAX_OVERLAP_MS;
        assert_eq!(check(p, 10), Ok(()));
        assert_eq!(check(p, 9), Err(CueError::StartRegression { index: 1 }));
    }

    #[test]
    fn nested_cues_cannot_hide_an_earlier_overlap() {
        let p = CuePolicy {
            max_overlap_ms: 10,
            ..policy()
        };
        let check = |start| {
            let cues = [cue(0, 100, "a"), cue(10, 20, "b"), cue(start, 120, "c")];
            validate_transcript_cues(p.scope, p, &cues)
        };
        assert_eq!(check(90), Ok(()));
        assert_eq!(check(89), Err(CueError::ExcessiveOverlap { index: 2 }));
    }

    #[test]
    fn rejects_blank_controls_and_invisibles_without_echoing_speech() {
        let p = policy();
        let check =
            |text: &str| validate_transcript_cues(p.scope, p, &[cue(0, 1, "a"), cue(1, 2, text)]);
        let invalid = Err(CueError::InvalidText { index: 1 });
        for text in ["", " \t\n\r\u{a0}", "\u{85}speech", "speech\u{2029}"] {
            assert_eq!(check(text), invalid);
        }
        for c in
            "\0\u{b}\u{c}\u{7f}\u{9f}\u{ad}\u{34f}\u{61c}\u{115f}\u{180e}\u{2800}\u{fe0f}\u{feff}"
                .chars()
                .chain('\u{200b}'..='\u{200f}')
                .chain('\u{2028}'..='\u{202e}')
                .chain('\u{2060}'..='\u{206f}')
                .chain('\u{e0000}'..='\u{e007f}')
        {
            let result = check(&format!("private{c}speech"));
            assert_eq!(result, invalid);
            assert_eq!(format!("{result:?}"), "Err(InvalidText { index: 1 })");
        }
    }

    #[test]
    fn charges_raw_utf8_bytes_including_whitespace() {
        let p = policy();
        let full = "é".repeat(MAX_CUE_BYTES / 2);
        assert_eq!(
            validate_transcript_cues(p.scope, p, &[cue(0, 1, &format!("{full}\t"))]),
            Err(CueError::CueTooLarge { index: 0 })
        );
        let mut cues = Vec::new();
        let mut start = 0;
        for _ in 0..MAX_TOTAL_TEXT_BYTES / MAX_CUE_BYTES {
            cues.push(cue(start, start + 1, &full));
            start += 1;
        }
        assert_eq!(validate_transcript_cues(p.scope, p, &cues), Ok(()));
        cues.push(cue(start, start + 1, "x"));
        assert_eq!(
            validate_transcript_cues(p.scope, p, &cues),
            Err(CueError::TranscriptTooLarge)
        );
    }

    #[test]
    fn caps_count_before_scanning_rows() {
        let p = policy();
        let mut cues: Vec<_> = (0..i64::try_from(MAX_CUES).unwrap())
            .map(|start| cue(start, start + 1, "a"))
            .collect();
        assert_eq!(validate_transcript_cues(p.scope, p, &cues), Ok(()));
        cues.push(cue(-1, 0, ""));
        assert_eq!(
            validate_transcript_cues(p.scope, p, &cues),
            Err(CueError::TooManyCues)
        );
    }
}
