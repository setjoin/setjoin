//! In-memory preview for one authenticated viewer of a completed Meet transcript.
//! Supply the complete, trusted snapshot and review for the same revision. Keep
//! authorization, consent, hold and retention current through delivery. Withhold
//! the transcript on error. This neither changes originals nor grants playback.
#![forbid(unsafe_code)]

use crate::transcript_retention_plan::{
    plan_transcript_retention, Action, Consent, LegalHold, Participant,
    PlanError as RetentionError, RecordingSnapshot, RetentionPolicy, SpeakerSegment, MAX_SEGMENTS,
};
use setjoin_contracts::ids::{ActorId, RecordingId};
use std::collections::BTreeMap;
use std::ops::Range;

pub const REDACTED: &str = "[redacted]";
pub const MAX_SEGMENT_BYTES: usize = 1024;
pub const MAX_TRANSCRIPT_BYTES: usize = 16 * 1024 * 1024;
/// Across both time inventories and all text reviews, before merging.
pub const MAX_SPANS: usize = 100_000;

#[derive(Clone, Copy)]
pub struct TranscriptSegment<'a> {
    /// Half-open offsets from the recording origin, as in retention.
    pub speech: SpeakerSegment,
    pub text: &'a str,
    /// Half-open UTF-8 byte ranges in this exact line. An absent review masks
    /// the entire line. Only a completed review can supply an empty slice.
    pub pii_bytes: Option<&'a [Range<usize>]>,
}

pub struct TranscriptSnapshot<'a> {
    pub recording: RecordingId,
    pub ended_at_secs: i64,
    pub duration_us: u64,
    pub hold: LegalHold,
    pub participants: &'a [Participant],
    pub segments: &'a [TranscriptSegment<'a>],
    /// First media PTS. Both time inventories use absolute, half-open PTS
    /// ranges in microseconds and may be unordered or overlap.
    pub origin_pts_us: u64,
    /// All gaps, including withdrawal windows from the consent withdrawal plan.
    pub consent_gaps_pts_us: &'a [Range<u64>],
    /// PII identified by time alone, without trustworthy text alignment.
    pub pii_pts_us: &'a [Range<u64>],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    Retention(RetentionError),
    AccessDenied,
    InvalidWindow,
    InvalidText,
    InvalidPiiRange,
    LimitExceeded,
}

/// Original recording offsets and plain text only. Keep even the visible
/// speech out of diagnostics. Fully masked rows have no speaker attribution.
#[derive(PartialEq, Eq)]
pub struct RedactedSegment {
    pub start_us: u64,
    pub end_us: u64,
    /// One-based pseudonym in order of first visible speech within this plan.
    pub speaker_number: Option<usize>,
    pub text: Box<str>,
}

pub struct TranscriptRedactionPlan {
    segments: Vec<RedactedSegment>,
}

impl TranscriptRedactionPlan {
    pub fn segments(&self) -> &[RedactedSegment] {
        &self.segments
    }
}

/// Any time intersection masks the whole row. Interpolating byte positions
/// from speech duration could expose words on either side of a boundary.
pub fn plan_transcript_redaction(
    snapshot: TranscriptSnapshot<'_>,
    policy: RetentionPolicy,
    now_secs: i64,
    viewer: ActorId,
) -> Result<TranscriptRedactionPlan, PlanError> {
    if snapshot.segments.len() > MAX_SEGMENTS {
        return Err(PlanError::Retention(RetentionError::TooManySegments));
    }
    let speech: Vec<_> = snapshot.segments.iter().map(|row| row.speech).collect();
    let retention = plan_transcript_retention(
        RecordingSnapshot {
            recording: snapshot.recording,
            ended_at_secs: snapshot.ended_at_secs,
            duration_us: snapshot.duration_us,
            hold: snapshot.hold,
            participants: snapshot.participants,
            segments: &speech,
        },
        policy,
        now_secs,
    )
    .map_err(PlanError::Retention)?;
    if !matches!(
        retention.summary().transcript,
        Action::Retain | Action::Redact
    ) || !snapshot
        .participants
        .iter()
        .any(|p| p.actor == viewer && p.may_view && p.consent == Consent::Granted)
    {
        return Err(PlanError::AccessDenied);
    }

    let windows = validated_windows(&snapshot)?;
    let mut bytes_left = MAX_TRANSCRIPT_BYTES;
    let mut spans_left = MAX_SPANS
        .checked_sub(windows.len())
        .ok_or(PlanError::LimitExceeded)?;
    let mut pending = windows.iter().peekable();
    let mut speakers = BTreeMap::new();
    let mut segments = Vec::with_capacity(snapshot.segments.len());
    for (index, row) in snapshot.segments.iter().enumerate() {
        // Charge even hidden rows and duplicates before scanning. Output grows
        // by at most one fixed marker per byte range or fully masked row.
        bytes_left = bytes_left
            .checked_sub(row.text.len())
            .ok_or(PlanError::LimitExceeded)?;
        if let Some(spans) = row.pii_bytes {
            spans_left = spans_left
                .checked_sub(spans.len())
                .ok_or(PlanError::LimitExceeded)?;
        }
        let SpeakerSegment {
            speaker,
            start_us,
            end_us,
        } = row.speech;
        // Retention validated playback order. Keep a long window pending
        // across rows, even if shorter windows are nested inside it.
        while pending.next_if(|w| w.end <= start_us).is_some() {}
        let masked = pending.peek().is_some_and(|w| w.start < end_us)
            || !retention.can_read_segment(snapshot.recording, viewer, index);
        let (speaker_number, text) = match reviewed_text(row, masked)? {
            None => (None, Box::from(REDACTED)),
            Some(text) => {
                let next = speakers
                    .len()
                    .checked_add(1)
                    .ok_or(PlanError::LimitExceeded)?;
                (Some(*speakers.entry(speaker).or_insert(next)), text)
            }
        };
        segments.push(RedactedSegment {
            start_us,
            end_us,
            speaker_number,
            text,
        });
    }
    Ok(TranscriptRedactionPlan { segments })
}

fn validated_windows(snapshot: &TranscriptSnapshot<'_>) -> Result<Vec<Range<u64>>, PlanError> {
    let origin = snapshot.origin_pts_us;
    let end = origin
        .checked_add(snapshot.duration_us)
        .ok_or(PlanError::InvalidWindow)?;
    let count = snapshot
        .consent_gaps_pts_us
        .len()
        .checked_add(snapshot.pii_pts_us.len())
        .filter(|&n| n <= MAX_SPANS)
        .ok_or(PlanError::LimitExceeded)?;
    let mut windows = Vec::with_capacity(count);
    for span in snapshot
        .consent_gaps_pts_us
        .iter()
        .chain(snapshot.pii_pts_us)
    {
        if span.is_empty() || span.end > end {
            return Err(PlanError::InvalidWindow);
        }
        let start_us = span
            .start
            .checked_sub(origin)
            .ok_or(PlanError::InvalidWindow)?;
        let end_us = span
            .end
            .checked_sub(origin)
            .ok_or(PlanError::InvalidWindow)?;
        windows.push(start_us..end_us);
    }
    windows.sort_unstable_by_key(|w| w.start);
    Ok(windows)
}

fn reviewed_text(row: &TranscriptSegment<'_>, masked: bool) -> Result<Option<Box<str>>, PlanError> {
    let text = row.text;
    if text.len() > MAX_SEGMENT_BYTES
        || text.trim().is_empty()
        || text.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{061c}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
    {
        return Err(PlanError::InvalidText);
    }
    let Some(spans) = row.pii_bytes else {
        return Ok(None);
    };
    for span in spans {
        if span.is_empty() || text.get(span.clone()).is_none() {
            return Err(PlanError::InvalidPiiRange);
        }
    }
    if masked {
        return Ok(None);
    }
    if spans.is_empty() {
        return Ok(Some(Box::from(text)));
    }

    // Emit one marker per connected union. Never copy a secret into the
    // output buffer or size that buffer from the unredacted line.
    let mut spans = spans.to_vec();
    spans.sort_unstable_by_key(|span| span.start);
    let mut pending = spans.into_iter().peekable();
    let mut visible = String::new();
    let mut cursor = 0;
    while let Some(mut span) = pending.next() {
        while let Some(next) = pending.next_if(|next| next.start <= span.end) {
            span.end = span.end.max(next.end);
        }
        if span.start == 0 && span.end == text.len() {
            return Ok(None);
        }
        visible.push_str(
            text.get(cursor..span.start)
                .ok_or(PlanError::InvalidPiiRange)?,
        );
        visible.push_str(REDACTED);
        cursor = span.end;
    }
    visible.push_str(text.get(cursor..).ok_or(PlanError::InvalidPiiRange)?);
    Ok(Some(visible.into_boxed_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transcript_retention_plan::Retention;
    use std::slice::from_ref;

    const POLICY: RetentionPolicy = RetentionPolicy {
        recording: Retention::Indefinite,
        transcript: Retention::Indefinite,
    };

    fn participant(id: i64) -> Participant {
        Participant {
            actor: ActorId::new(id).unwrap(),
            consent: Consent::Granted,
            may_view: true,
        }
    }

    fn row(id: i64, start_us: u64, end_us: u64, text: &str) -> TranscriptSegment<'_> {
        TranscriptSegment {
            speech: SpeakerSegment {
                speaker: participant(id).actor,
                start_us,
                end_us,
            },
            text,
            pii_bytes: Some(&[]),
        }
    }

    fn snapshot<'a>(
        participants: &'a [Participant],
        segments: &'a [TranscriptSegment<'a>],
    ) -> TranscriptSnapshot<'a> {
        TranscriptSnapshot {
            recording: RecordingId::new(1).unwrap(),
            ended_at_secs: 10,
            duration_us: 50,
            hold: LegalHold::Clear,
            participants,
            segments,
            origin_pts_us: 100,
            consent_gaps_pts_us: &[],
            pii_pts_us: &[],
        }
    }

    fn plan(input: TranscriptSnapshot<'_>) -> Result<TranscriptRedactionPlan, PlanError> {
        plan_transcript_redaction(input, POLICY, 10, participant(7).actor)
    }

    #[test]
    fn overlapping_windows_mask_whole_rows_but_touching_edges_are_clear() -> Result<(), PlanError> {
        let rows = [
            row(7, 0, 10, "before"),
            row(7, 10, 20, "private"),
            row(7, 20, 30, "private"),
            row(7, 30, 40, "private"),
            row(7, 40, 50, "after"),
        ];
        let result = plan(TranscriptSnapshot {
            consent_gaps_pts_us: &[112..113, 110..121, 110..121],
            pii_pts_us: &[139..140, 120..131],
            ..snapshot(&[participant(7)], &rows)
        })?;
        let lines: Vec<_> = result
            .segments()
            .iter()
            .map(|s| (s.start_us, s.end_us, s.speaker_number, s.text.as_ref()))
            .collect();
        assert_eq!(
            lines,
            [
                (0, 10, Some(1), "before"),
                (10, 20, None, REDACTED),
                (20, 30, None, REDACTED),
                (30, 40, None, REDACTED),
                (40, 50, Some(1), "after"),
            ]
        );
        Ok(())
    }

    #[test]
    fn byte_ranges_merge_adjacent_nested_and_duplicate_utf8_spans() -> Result<(), PlanError> {
        let spans = [10..11, 2..8, 2..5, 2..8, 1..5, 1..2, 11..12];
        let line = TranscriptSegment {
            pii_bytes: Some(&spans),
            ..row(7, 0, 1, "Ax中文BC42D")
        };
        let result = plan(snapshot(&[participant(7)], &[line]))?;
        let output = result.segments().first().unwrap();
        assert_eq!(output.text.as_ref(), "A[redacted]BC[redacted]D");
        assert_eq!(output.speaker_number, Some(1));
        Ok(())
    }

    #[test]
    fn hidden_lengths_and_identities_do_not_affect_output_or_numbering() -> Result<(), PlanError> {
        let preview = |secret: &str, id| {
            let hidden = Participant {
                consent: Consent::Withdrawn,
                ..participant(id)
            };
            let text = format!("a{secret}z");
            let span = 1..text.len() - 1;
            let rows = [
                row(id, 0, 5, secret),
                TranscriptSegment {
                    pii_bytes: None,
                    ..row(2, 5, 10, secret)
                },
                TranscriptSegment {
                    pii_bytes: Some(&[1..3, 0..1]),
                    ..row(2, 10, 15, "abc")
                },
                TranscriptSegment {
                    pii_bytes: Some(from_ref(&span)),
                    ..row(7, 15, 20, &text)
                },
                row(2, 25, 30, "second"),
                row(7, 30, 35, "again"),
            ];
            plan(snapshot(&[participant(2), hidden, participant(7)], &rows))
        };
        let a = preview("x", 8)?;
        let b = preview("a longer secret 🦀", 99)?;
        assert!(a.segments() == b.segments());
        let lines: Vec<_> = a
            .segments()
            .iter()
            .map(|s| (s.speaker_number, s.text.as_ref()))
            .collect();
        assert_eq!(
            lines,
            [
                (None, REDACTED),
                (None, REDACTED),
                (None, REDACTED),
                (Some(1), "a[redacted]z"),
                (Some(2), "second"),
                (Some(1), "again"),
            ]
        );
        Ok(())
    }

    #[test]
    fn checked_pts_conversion_handles_last_tick_and_rejects_invalid_windows(
    ) -> Result<(), PlanError> {
        let roster = [participant(7)];
        let rows = [row(7, 49, 50, "end")];
        let input = || snapshot(&roster, &rows);
        let last = u64::MAX - 1..u64::MAX;
        let result = plan(TranscriptSnapshot {
            origin_pts_us: u64::MAX - 50,
            pii_pts_us: from_ref(&last),
            ..input()
        })?;
        assert_eq!(result.segments().first().unwrap().text.as_ref(), REDACTED);
        assert_eq!(
            plan(TranscriptSnapshot {
                origin_pts_us: u64::MAX - 49,
                ..input()
            })
            .err(),
            Some(PlanError::InvalidWindow)
        );
        for (start, end) in [(99, 110), (105, 105), (130, 120), (140, 151)] {
            let gap = start..end;
            assert_eq!(
                plan(TranscriptSnapshot {
                    consent_gaps_pts_us: from_ref(&gap),
                    ..input()
                })
                .err(),
                Some(PlanError::InvalidWindow)
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_byte_boundaries_fail_even_on_a_withdrawn_row() {
        let roster = [
            participant(7),
            Participant {
                consent: Consent::Withdrawn,
                ..participant(2)
            },
        ];
        for (start, end) in [(0, 1), (1, 3), (3, 3), (4, 3), (3, usize::MAX)] {
            let span = start..end;
            let rows = [
                row(7, 0, 1, "first"),
                TranscriptSegment {
                    pii_bytes: Some(from_ref(&span)),
                    ..row(2, 1, 2, "私a")
                },
            ];
            assert_eq!(
                plan(snapshot(&roster, &rows)).err(),
                Some(PlanError::InvalidPiiRange)
            );
        }
    }

    #[test]
    fn no_preview_for_held_expired_or_unauthorized_transcripts() {
        let viewer = participant(7);
        let roster = [viewer];
        let rows = [row(7, 0, 5, "text")];
        let input = || snapshot(&roster, &rows);
        assert_eq!(
            plan(TranscriptSnapshot {
                hold: LegalHold::Active,
                ..input()
            })
            .err(),
            Some(PlanError::AccessDenied)
        );
        assert_eq!(
            plan(TranscriptSnapshot {
                hold: LegalHold::Unknown,
                ..input()
            })
            .err(),
            Some(PlanError::Retention(RetentionError::UnknownHold))
        );
        let expired = RetentionPolicy {
            transcript: Retention::Days(1),
            ..POLICY
        };
        assert_eq!(
            plan_transcript_redaction(input(), expired, 86_410, viewer.actor).err(),
            Some(PlanError::AccessDenied)
        );
        for denied in [
            Participant {
                may_view: false,
                ..viewer
            },
            Participant {
                consent: Consent::Withdrawn,
                ..viewer
            },
        ] {
            assert_eq!(
                plan(snapshot(&[denied], &rows)).err(),
                Some(PlanError::AccessDenied)
            );
        }
        assert_eq!(
            plan_transcript_redaction(input(), POLICY, 10, participant(9).actor).err(),
            Some(PlanError::AccessDenied)
        );
    }

    #[test]
    fn rejects_ambiguous_roster_and_speech() {
        let viewer = participant(7);
        let line = row(7, 0, 10, "line");
        let unknown = Participant {
            consent: Consent::Unknown,
            ..viewer
        };
        for (participants, rows, error) in [
            (&[unknown][..], &[line][..], RetentionError::UnknownConsent),
            (
                &[viewer, viewer],
                &[line],
                RetentionError::DuplicateParticipant,
            ),
            (
                &[viewer],
                &[row(2, 0, 10, "line")],
                RetentionError::UnknownSpeaker,
            ),
            (
                &[viewer],
                &[line, line],
                RetentionError::InvalidSegmentRange,
            ),
            (
                &[viewer],
                &[row(7, 0, 51, "line")],
                RetentionError::InvalidSegmentRange,
            ),
        ] {
            assert_eq!(
                plan(snapshot(participants, rows)).err(),
                Some(PlanError::Retention(error))
            );
        }
    }

    #[test]
    fn bounds_include_masked_text_and_all_raw_spans() {
        let roster = [participant(7)];
        for invalid in [
            "",
            " ",
            "a\nb",
            "a\u{202e}b",
            &"x".repeat(MAX_SEGMENT_BYTES + 1),
        ] {
            assert_eq!(
                plan(snapshot(&roster, &[row(7, 0, 1, invalid)])).err(),
                Some(PlanError::InvalidText)
            );
        }
        let repeated = vec![0..1; MAX_SPANS];
        let line = TranscriptSegment {
            pii_bytes: Some(&repeated),
            ..row(7, 0, 1, "a")
        };
        let gap = 100..101;
        assert_eq!(
            plan(TranscriptSnapshot {
                consent_gaps_pts_us: from_ref(&gap),
                ..snapshot(&roster, &[line])
            })
            .err(),
            Some(PlanError::LimitExceeded)
        );
        let text = "x".repeat(MAX_SEGMENT_BYTES);
        let rows: Vec<_> = (0..=MAX_TRANSCRIPT_BYTES / MAX_SEGMENT_BYTES)
            .map(|i| {
                let start = u64::try_from(i).unwrap();
                TranscriptSegment {
                    pii_bytes: None,
                    ..row(7, start, start + 1, &text)
                }
            })
            .collect();
        assert_eq!(
            plan(TranscriptSnapshot {
                duration_us: 20_000,
                ..snapshot(&roster, &rows)
            })
            .err(),
            Some(PlanError::LimitExceeded)
        );
    }
}
