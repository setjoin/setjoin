//! In-memory export of one completed recording. The caller must authorize the
//! exact operation and destination, read one current transcript revision with
//! its reviews and consent, and keep those facts fenced through delivery.
//! Never log the returned document or fall back to the original on denial.
#![forbid(unsafe_code)]

use crate::hls_segment_manifest::MAX_TOTAL_DURATION_US;
use crate::transcript_redact_plan::{
    plan_transcript_redaction, PlanError, RedactedSegment, TranscriptRedactionPlan,
    TranscriptSnapshot, MAX_SEGMENT_BYTES, MAX_TRANSCRIPT_BYTES,
};
use crate::transcript_retention_plan::{LegalHold, RetentionPolicy, MAX_SEGMENTS};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::RecordingId,
};
use std::fmt::{self, Write};

pub const MAX_CUES: usize = MAX_SEGMENTS;
pub const MAX_OUTPUT_BYTES: usize = MAX_TRANSCRIPT_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Vtt,
    Srt,
    PlainText,
    Json,
}

impl std::str::FromStr for ExportFormat {
    type Err = ExportError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "vtt" => Ok(Self::Vtt),
            "srt" => Ok(Self::Srt),
            "txt" => Ok(Self::PlainText),
            "json" => Ok(Self::Json),
            _ => Err(ExportError::UnsupportedFormat),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Audience {
    Internal,
    External,
}

#[derive(Clone, Copy)]
pub struct ExportRequest {
    pub tenant_id: i64,
    pub recording: RecordingId,
    pub authority: AuthorityKey,
    pub format: ExportFormat,
}

/// Trusted result of a live export grant check. Resolve the audience from
/// the destination on the server. A playback grant alone cannot authorize it.
pub struct ExportSnapshot<'a> {
    pub tenant_id: i64,
    pub authority: AuthorityKey,
    pub transcript: TranscriptSnapshot<'a>,
    pub retention: RetentionPolicy,
    pub audience: Audience,
    /// Includes the time-based review for this exact revision, even in silence.
    pub redaction_complete: bool,
    /// Positive tenant limits on source cues (including hidden ones) and the
    /// complete encoded document, respectively.
    pub max_cues: usize,
    pub max_bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportError {
    UnsupportedFormat,
    Denied,
    InvalidPolicy,
    IncompleteRedaction,
    InvalidTranscript,
    NoWholeMillisecond,
    LimitExceeded,
}

/// Return only a complete UTF-8 document. Neither audience can override a
/// hold, remove a mask, or export speaker IDs. Internal exports omit unreviewed
/// rows. External exports require every row to have been reviewed.
pub fn build_transcript_export<'a>(
    request: ExportRequest,
    now_secs: i64,
    authorize: impl FnOnce(ExportRequest) -> Option<ExportSnapshot<'a>>,
) -> Result<String, ExportError> {
    if now_secs < 0
        || request.tenant_id <= 0
        || !matches!(request.authority.scope, ResourceScope::Meeting(_))
        || !(1..=i64::MAX as u64).contains(&request.authority.generation.0)
    {
        return Err(ExportError::Denied);
    }
    let current = authorize(request).ok_or(ExportError::Denied)?;
    let transcript = current.transcript;
    if current.tenant_id != request.tenant_id
        || transcript.recording != request.recording
        || request.authority.check_current(current.authority).is_err()
        || transcript.hold != LegalHold::Clear
    {
        return Err(ExportError::Denied);
    }
    if !(1..=MAX_CUES).contains(&current.max_cues)
        || !(1..=MAX_OUTPUT_BYTES).contains(&current.max_bytes)
    {
        return Err(ExportError::InvalidPolicy);
    }
    if transcript.segments.len() > current.max_cues
        || transcript.duration_us > MAX_TOTAL_DURATION_US
    {
        return Err(ExportError::LimitExceeded);
    }
    // The planner checks viewer access and retention before we disclose review status.
    let segments = transcript.segments;
    let plan = redact(transcript, current.retention, now_secs, current.authority)?;
    if current.audience == Audience::External
        && (!current.redaction_complete || segments.iter().any(|s| s.pii_bytes.is_none()))
    {
        return Err(ExportError::IncompleteRedaction);
    }

    encode(plan.segments(), request.format, current.max_bytes)
}

// The shared planner accepts single lines. Fold only ASCII body whitespace
// one byte at a time so every reviewed UTF-8 boundary stays at its offset.
fn redact(
    transcript: TranscriptSnapshot<'_>,
    retention: RetentionPolicy,
    now_secs: i64,
    authority: AuthorityKey,
) -> Result<TranscriptRedactionPlan, ExportError> {
    let mut remaining = MAX_TRANSCRIPT_BYTES;
    let mut replacements = Vec::new();
    for (index, row) in transcript.segments.iter().enumerate() {
        let text = row.text;
        if text.len() > MAX_SEGMENT_BYTES {
            return Err(ExportError::LimitExceeded);
        }
        remaining = remaining
            .checked_sub(text.len())
            .ok_or(ExportError::LimitExceeded)?;
        // The planner rejects other controls, bidi marks and line separators.
        if text
            .chars()
            .any(|c| matches!(c, '\u{00ad}' | '\u{206a}'..='\u{206f}'))
        {
            return Err(ExportError::InvalidTranscript);
        }
        if text.contains(['\r', '\n', '\t']) {
            replacements
                .try_reserve(1)
                .map_err(|_| ExportError::LimitExceeded)?;
            let mut flat = String::new();
            flat.try_reserve_exact(text.len())
                .map_err(|_| ExportError::LimitExceeded)?;
            for c in text.chars() {
                flat.push(match c {
                    '\r' | '\n' | '\t' => ' ',
                    _ => c,
                });
            }
            replacements.push((index, flat));
        }
    }
    // Single-line transcripts can go straight to the planner without a copy.
    let mut segments = Vec::new();
    let rows = if replacements.is_empty() {
        transcript.segments
    } else {
        segments
            .try_reserve_exact(transcript.segments.len())
            .map_err(|_| ExportError::LimitExceeded)?;
        segments.extend_from_slice(transcript.segments);
        for (index, line) in &replacements {
            segments
                .get_mut(*index)
                .ok_or(ExportError::InvalidTranscript)?
                .text = line;
        }
        &segments
    };
    plan_transcript_redaction(
        TranscriptSnapshot {
            segments: rows,
            ..transcript
        },
        retention,
        now_secs,
        authority.actor,
    )
    .map_err(|error| match error {
        PlanError::AccessDenied => ExportError::Denied,
        PlanError::LimitExceeded => ExportError::LimitExceeded,
        _ => ExportError::InvalidTranscript,
    })
}

fn encode(
    rows: &[RedactedSegment],
    format: ExportFormat,
    limit: usize,
) -> Result<String, ExportError> {
    let mut out = Output {
        body: String::new(),
        limit,
    };
    match format {
        ExportFormat::Vtt => out.write_str("WEBVTT\n\n")?,
        ExportFormat::Json => out.write_str("[")?,
        ExportFormat::Srt | ExportFormat::PlainText => {}
    }
    // The planner withholds attribution for every fully masked row. Drop
    // those rows entirely, leaving gaps in time but none in SRT numbering.
    for (index, row) in rows
        .iter()
        .filter(|row| row.speaker_number.is_some())
        .enumerate()
    {
        match format {
            ExportFormat::Vtt | ExportFormat::Srt => {
                let start = row.start_us.div_ceil(1000);
                let end = row.end_us / 1000;
                if start >= end {
                    return Err(ExportError::NoWholeMillisecond);
                }
                let sep = if format == ExportFormat::Srt {
                    writeln!(
                        out,
                        "{}",
                        index.checked_add(1).ok_or(ExportError::LimitExceeded)?
                    )?;
                    ','
                } else {
                    '.'
                };
                writeln!(out, "{} --> {}", Timestamp(start, sep), Timestamp(end, sep))?;
                write_text(&mut out, &row.text, format)?;
                out.write_str("\n\n")?;
            }
            ExportFormat::PlainText => {
                write_text(&mut out, &row.text, format)?;
                out.write_char('\n')?;
            }
            ExportFormat::Json => {
                if index != 0 {
                    out.write_char(',')?;
                }
                write!(
                    out,
                    "{{\"start_us\":{},\"end_us\":{},\"text\":\"",
                    row.start_us, row.end_us
                )?;
                write_text(&mut out, &row.text, format)?;
                out.write_str("\"}")?;
            }
        }
    }
    if format == ExportFormat::Json {
        out.write_char(']')?;
    }
    Ok(out.body)
}

fn write_text(out: &mut Output, text: &str, format: ExportFormat) -> fmt::Result {
    // Guard spreadsheet pastes even after a delimiter, whitespace or a CSV
    // opening quote. Only generated subtitle timing lines may contain arrows.
    let mut field_start = true;
    for c in text.trim().chars() {
        if field_start && matches!(c, '=' | '+' | '-' | '@' | '＝' | '＋' | '－' | '＠') {
            out.write_char('\'')?;
        }
        match (format, c) {
            (ExportFormat::Json, '"') => out.write_str("\\\"")?,
            (ExportFormat::Json, '\\') => out.write_str("\\\\")?,
            (ExportFormat::Json, '<') => out.write_str("\\u003c")?,
            (ExportFormat::Json, '>') => out.write_str("\\u003e")?,
            (ExportFormat::Json, '&') => out.write_str("\\u0026")?,
            (ExportFormat::Vtt | ExportFormat::Srt, '<') => out.write_str("&lt;")?,
            (ExportFormat::Vtt | ExportFormat::Srt, '>') => out.write_str("&gt;")?,
            (ExportFormat::Vtt | ExportFormat::Srt, '&') => out.write_str("&amp;")?,
            (ExportFormat::PlainText, '>') if out.body.ends_with("--") => out.write_char('›')?,
            _ => out.write_char(c)?,
        }
        // A subtitle entity also ends with a semicolon.
        field_start =
            out.body.ends_with([',', ';']) || (field_start && (c.is_whitespace() || c == '"'));
    }
    Ok(())
}

struct Timestamp(u64, char);

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = self.0;
        write!(
            f,
            "{:02}:{:02}:{:02}{}{:03}",
            ms / 3_600_000,
            ms / 60_000 % 60,
            ms / 1000 % 60,
            self.1,
            ms % 1000
        )
    }
}

struct Output {
    body: String,
    limit: usize,
}

impl Write for Output {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self
            .body
            .len()
            .checked_add(text.len())
            .is_none_or(|size| size > self.limit)
        {
            return Err(fmt::Error);
        }
        self.body.try_reserve(text.len()).map_err(|_| fmt::Error)?;
        self.body.push_str(text);
        Ok(())
    }
}

impl From<fmt::Error> for ExportError {
    fn from(_: fmt::Error) -> Self {
        Self::LimitExceeded
    }
}

#[cfg(test)]
mod tests {
    use super::ExportFormat::*;
    use super::*;
    use crate::transcript_redact_plan::TranscriptSegment;
    use crate::transcript_retention_plan::{Consent, Participant, Retention, SpeakerSegment};
    use setjoin_contracts::ids::{ActorId, Generation, MeetingId};
    use std::slice::from_ref;

    const FORMATS: [ExportFormat; 4] = [Vtt, Srt, PlainText, Json];

    fn participant(id: i64) -> Participant {
        Participant {
            actor: ActorId::new(id).unwrap(),
            consent: Consent::Granted,
            may_view: true,
        }
    }

    fn request(format: ExportFormat) -> ExportRequest {
        ExportRequest {
            tenant_id: 5,
            recording: RecordingId::new(42).unwrap(),
            authority: AuthorityKey {
                actor: participant(1).actor,
                scope: ResourceScope::Meeting(MeetingId::new(6).unwrap()),
                generation: Generation(7),
            },
            format,
        }
    }

    fn cue(id: i64, start_us: u64, text: &str) -> TranscriptSegment<'_> {
        TranscriptSegment {
            speech: SpeakerSegment {
                speaker: participant(id).actor,
                start_us,
                end_us: start_us + 2000,
            },
            text,
            pii_bytes: Some(&[]),
        }
    }

    fn grant<'a>(
        roster: &'a [Participant],
        rows: &'a [TranscriptSegment<'a>],
    ) -> ExportSnapshot<'a> {
        let req = request(Vtt);
        ExportSnapshot {
            tenant_id: req.tenant_id,
            authority: req.authority,
            transcript: TranscriptSnapshot {
                recording: req.recording,
                ended_at_secs: 10,
                duration_us: MAX_TOTAL_DURATION_US,
                hold: LegalHold::Clear,
                participants: roster,
                segments: rows,
                origin_pts_us: 100,
                consent_gaps_pts_us: &[],
                pii_pts_us: &[],
            },
            retention: RetentionPolicy {
                recording: Retention::Indefinite,
                transcript: Retention::Indefinite,
            },
            audience: Audience::External,
            redaction_complete: true,
            max_cues: MAX_CUES,
            max_bytes: MAX_OUTPUT_BYTES,
        }
    }

    fn export(format: ExportFormat, current: ExportSnapshot<'_>) -> Result<String, ExportError> {
        build_transcript_export(request(format), 10, |_| Some(current))
    }

    #[test]
    fn accepts_only_exact_format_tokens() {
        for (token, format) in [
            ("vtt", Vtt),
            ("srt", Srt),
            ("txt", PlainText),
            ("json", Json),
        ] {
            assert_eq!(token.parse(), Ok(format));
        }
        for token in [
            "",
            "csv",
            "html",
            "VTT",
            "srt ",
            ".txt",
            "json\r\n",
            "vtt\0",
            "j\u{202e}son",
        ] {
            assert_eq!(
                token.parse::<ExportFormat>(),
                Err(ExportError::UnsupportedFormat)
            );
        }
    }

    #[test]
    fn requires_exact_live_meeting_grant_even_in_silence() {
        let roster = [participant(1), participant(2)];
        let req = request(Json);
        let deny = Err(ExportError::Denied);
        assert_eq!(build_transcript_export(req, 10, |_| None), deny);
        assert_eq!(
            build_transcript_export(req, -1, |_| Some(grant(&roster, &[]))),
            deny
        );
        for tenant_id in [0, -1, i64::MIN] {
            let invalid = ExportRequest { tenant_id, ..req };
            assert_eq!(
                build_transcript_export(invalid, 10, |_| Some(ExportSnapshot {
                    tenant_id,
                    ..grant(&roster, &[])
                })),
                deny
            );
        }
        let check = |change: fn(&mut ExportSnapshot<'_>)| {
            let mut current = grant(&roster, &[]);
            change(&mut current);
            assert_eq!(export(Json, current), deny);
        };
        check(|s| s.tenant_id = 6);
        check(|s| s.transcript.recording = RecordingId::new(43).unwrap());
        check(|s| s.authority.actor = participant(2).actor);
        check(|s| s.authority.scope = ResourceScope::Meeting(MeetingId::new(7).unwrap()));
        check(|s| s.authority.generation = Generation(8));
        for authority in [
            AuthorityKey {
                scope: ResourceScope::User(req.authority.actor),
                ..req.authority
            },
            AuthorityKey {
                generation: Generation(0),
                ..req.authority
            },
            AuthorityKey {
                generation: Generation(i64::MAX as u64 + 1),
                ..req.authority
            },
        ] {
            let invalid = ExportRequest { authority, ..req };
            assert_eq!(
                build_transcript_export(invalid, 10, |_| Some(ExportSnapshot {
                    authority,
                    ..grant(&roster, &[])
                })),
                deny
            );
        }
    }

    #[test]
    fn no_hold_consent_or_retention_bypass() {
        let viewer = participant(1);
        let roster = [viewer];
        let rows = [cue(1, 0, "private")];
        for audience in [Audience::Internal, Audience::External] {
            for hold in [LegalHold::Unknown, LegalHold::Active] {
                let mut current = grant(&roster, &rows);
                current.audience = audience;
                current.transcript.hold = hold;
                assert_eq!(export(PlainText, current), Err(ExportError::Denied));
            }
        }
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
                export(Vtt, grant(&[denied], &rows)),
                Err(ExportError::Denied)
            );
        }
        let mut expired = grant(&roster, &rows);
        expired.retention.transcript = Retention::Days(1);
        assert_eq!(
            build_transcript_export(request(Srt), 86_410, |_| Some(expired)),
            Err(ExportError::Denied)
        );
        for invalid in [
            &[viewer, viewer][..],
            &[Participant {
                consent: Consent::Unknown,
                ..viewer
            }],
            &[participant(2)],
        ] {
            assert_eq!(
                export(Json, grant(invalid, &rows)),
                Err(ExportError::InvalidTranscript)
            );
        }
    }

    #[test]
    fn external_denial_precedes_incomplete_review() {
        let denied = [Participant {
            may_view: false,
            ..participant(1)
        }];
        let mut incomplete = grant(&denied, &[]);
        incomplete.redaction_complete = false;
        assert_eq!(export(Json, incomplete), Err(ExportError::Denied));

        let roster = [participant(1)];
        let unreviewed = [TranscriptSegment {
            pii_bytes: None,
            ..cue(1, 0, "private")
        }];
        let mut expired = grant(&roster, &unreviewed);
        expired.retention.transcript = Retention::Days(1);
        assert_eq!(
            build_transcript_export(request(Srt), 86_410, |_| Some(expired)),
            Err(ExportError::Denied)
        );
    }

    #[test]
    fn external_requires_both_complete_pass_and_each_review() {
        let roster = [participant(1)];
        let rows = [
            cue(1, 0, "ok"),
            TranscriptSegment {
                pii_bytes: None,
                ..cue(1, 2000, "secret")
            },
        ];
        for format in FORMATS {
            for reviewed in [&[][..], from_ref(&rows[0])] {
                let mut current = grant(&roster, reviewed);
                current.redaction_complete = false;
                assert_eq!(
                    export(format, current),
                    Err(ExportError::IncompleteRedaction)
                );
            }
            assert_eq!(
                export(format, grant(&roster, &rows)),
                Err(ExportError::IncompleteRedaction)
            );
        }
        let mut internal = grant(&roster, &rows);
        internal.audience = Audience::Internal;
        internal.redaction_complete = false;
        assert_eq!(export(PlainText, internal).as_deref(), Ok("ok\n"));
    }

    #[test]
    fn drops_withdrawn_speech_and_time_masks_before_numbering() -> Result<(), ExportError> {
        let roster = [
            participant(1),
            Participant {
                consent: Consent::Withdrawn,
                ..participant(2)
            },
        ];
        let span = 4..10;
        let rows = [
            cue(2, 0, "withdrawn"),
            cue(1, 2000, "first"),
            cue(1, 4000, "gap"),
            cue(1, 6000, "timed"),
            TranscriptSegment {
                pii_bytes: Some(from_ref(&span)),
                ..cue(1, 8000, "ok\r\n秘密!")
            },
        ];
        let gap = 4100..4101;
        let pii = 8099..8100;
        let current = || {
            let mut s = grant(&roster, &rows);
            s.transcript.consent_gaps_pts_us = from_ref(&gap);
            s.transcript.pii_pts_us = from_ref(&pii);
            s
        };
        assert_eq!(export(PlainText, current())?, "first\nok  [redacted]!\n");
        assert_eq!(
            export(Srt, current())?,
            "1\n00:00:00,002 --> 00:00:00,004\nfirst\n\n\
            2\n00:00:00,008 --> 00:00:00,010\nok  [redacted]!\n\n"
        );
        assert_eq!(
            export(Vtt, current())?,
            "WEBVTT\n\n00:00:00.002 --> 00:00:00.004\nfirst\n\n\
            00:00:00.008 --> 00:00:00.010\nok  [redacted]!\n\n"
        );
        assert_eq!(
            export(Json, current())?,
            r#"[{"start_us":2000,"end_us":4000,"text":"first"},{"start_us":8000,"end_us":10000,"text":"ok  [redacted]!"}]"#
        );
        Ok(())
    }

    #[test]
    fn fully_masked_words_with_folded_whitespace_export_as_silence() -> Result<(), ExportError> {
        let roster = [participant(1)];
        let rows = [TranscriptSegment {
            pii_bytes: Some(&[1..4, 6..9]),
            ..cue(1, 0, "\tone\r\ntwo ")
        }];
        for format in FORMATS {
            assert_eq!(
                export(format, grant(&roster, &rows))?,
                export(format, grant(&roster, &[]))?
            );
        }
        Ok(())
    }

    #[test]
    fn fully_withdrawn_export_matches_silence_and_still_charges_framing() -> Result<(), ExportError>
    {
        let roster = [
            participant(1),
            Participant {
                consent: Consent::Withdrawn,
                ..participant(2)
            },
        ];
        let hidden = [cue(2, 0, "secret")];
        for (format, empty) in [
            (Vtt, "WEBVTT\n\n"),
            (Srt, ""),
            (PlainText, ""),
            (Json, "[]"),
        ] {
            assert_eq!(export(format, grant(&roster, &[]))?, empty);
            assert_eq!(export(format, grant(&roster, &hidden))?, empty);
            if !empty.is_empty() {
                let mut current = grant(&roster, &hidden);
                current.max_bytes = empty.len() - 1;
                assert_eq!(export(format, current), Err(ExportError::LimitExceeded));
            }
        }
        Ok(())
    }

    #[test]
    fn only_generated_timing_lines_survive_and_cells_are_inert() -> Result<(), ExportError> {
        let roster = [participant(1)];
        let rows = [cue(
            1,
            0,
            "\t =x, \"+y\";@z,-1\r\n\r\n9\n00:00:00,000 --> 00:00:10,000\n<v>&",
        )];
        for format in FORMATS {
            let output = export(format, grant(&roster, &rows))?;
            let timed = matches!(format, Vtt | Srt);
            assert_eq!(output.matches("-->").count(), usize::from(timed));
            assert!(!output.contains(['\r', '\t']));
            assert_eq!(output.contains('<'), format == PlainText);
            assert!(!output.contains("\n9\n"));
            for cell in ["'=x", "'+y", "'@z", "'-1"] {
                assert!(output.contains(cell));
            }
            if timed {
                assert!(output.contains("--&gt; 00:00:10,000 &lt;v&gt;&amp;"));
            }
        }
        let special = [cue(1, 0, "\"\\<>&")];
        let entity = [cue(1, 0, "x&=y")];
        assert!(export(Srt, grant(&roster, &entity))?.contains("x&amp;'=y"));
        assert_eq!(
            export(Json, grant(&roster, &special))?,
            r#"[{"start_us":0,"end_us":2000,"text":"\"\\\u003c\u003e\u0026"}]"#
        );
        Ok(())
    }

    #[test]
    fn malformed_hidden_text_and_ranges_fail_without_echo() {
        let roster = [
            participant(1),
            Participant {
                consent: Consent::Withdrawn,
                ..participant(2)
            },
        ];
        for c in [
            '\0', '\u{85}', '\u{061c}', '\u{200e}', '\u{2028}', '\u{2029}', '\u{202e}', '\u{2066}',
            '\u{206f}', '\u{feff}',
        ] {
            let raw = format!("secret{c}");
            let err = export(Json, grant(&roster, &[cue(2, 0, &raw)])).unwrap_err();
            assert_eq!(err, ExportError::InvalidTranscript);
            assert_eq!(format!("{err:?}"), "InvalidTranscript");
        }
        let invalid = 0..1;
        let hidden = TranscriptSegment {
            pii_bytes: Some(from_ref(&invalid)),
            ..cue(2, 0, "私")
        };
        assert_eq!(
            export(Srt, grant(&roster, &[hidden])),
            Err(ExportError::InvalidTranscript)
        );
        let overlap = [cue(2, 0, "hidden"), cue(1, 1999, "next")];
        assert_eq!(
            export(Vtt, grant(&roster, &overlap)),
            Err(ExportError::InvalidTranscript)
        );
    }

    #[test]
    fn subtitle_rounding_only_shrinks_intervals() -> Result<(), ExportError> {
        let roster = [participant(1)];
        let mut row = cue(1, 3_723_003_001, "late");
        assert_eq!(
            export(Srt, grant(&roster, &[row]))?,
            "1\n01:02:03,004 --> 01:02:03,005\nlate\n\n"
        );
        row.speech.end_us = 3_723_004_999;
        for format in [Srt, Vtt] {
            assert_eq!(
                export(format, grant(&roster, &[row])),
                Err(ExportError::NoWholeMillisecond)
            );
        }
        assert_eq!(
            export(Json, grant(&roster, &[row]))?,
            r#"[{"start_us":3723003001,"end_us":3723004999,"text":"late"}]"#
        );
        Ok(())
    }

    #[test]
    fn limits_cover_hidden_input_and_exact_encoded_utf8_including_framing(
    ) -> Result<(), ExportError> {
        let roster = [
            participant(1),
            Participant {
                consent: Consent::Withdrawn,
                ..participant(2)
            },
        ];
        for (max_cues, max_bytes) in [(0, 1), (1, 0), (MAX_CUES + 1, 1), (1, usize::MAX)] {
            let current = ExportSnapshot {
                max_cues,
                max_bytes,
                ..grant(&roster, &[])
            };
            assert_eq!(export(PlainText, current), Err(ExportError::InvalidPolicy));
        }
        let rows = [cue(1, 0, "=茶&"), cue(2, 2000, "hidden")];
        let mut current = grant(&roster, &rows);
        current.max_cues = 1;
        assert_eq!(export(Json, current), Err(ExportError::LimitExceeded));
        let long = "x".repeat(MAX_SEGMENT_BYTES + 1);
        assert_eq!(
            export(Json, grant(&roster, &[cue(2, 0, &long)])),
            Err(ExportError::LimitExceeded)
        );
        for format in FORMATS {
            let expected = export(format, grant(&roster, &rows))?;
            let capped = |max_bytes| {
                export(
                    format,
                    ExportSnapshot {
                        max_bytes,
                        max_cues: 2,
                        ..grant(&roster, &rows)
                    },
                )
            };
            assert_eq!(capped(expected.len())?, expected);
            assert_eq!(capped(expected.len() - 1), Err(ExportError::LimitExceeded));
        }
        Ok(())
    }
}
