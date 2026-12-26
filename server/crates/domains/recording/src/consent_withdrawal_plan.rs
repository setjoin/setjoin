//! In-memory withdrawal preview for one complete recording and rendition.
//! Supply a trusted transcript snapshot and verified media inventory. Check
//! current withdrawal authority in the callback and keep the exact versions,
//! consent and hold fenced through use. On error withhold access and re-plan.
//! No text, storage operations, playback grants or physical deletion here.
#![forbid(unsafe_code)]

use crate::hls_segment_manifest::{build_segment_manifest, ManifestError, ManifestFence, Segment};
use crate::transcript_retention_plan::{
    plan_transcript_retention, Action, LegalHold, PlanError as RetentionError, RecordingSnapshot,
    Retention, RetentionPolicy, SpeakerSegment,
};
use setjoin_contracts::{
    authority::AuthorityKey,
    command::request_digest_v1,
    ids::{Digest, RecordingId},
};
use std::fmt::Write;
use std::ops::Range;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Unchanged,
    /// Withhold the original. Speech timing cannot establish that a withdrawn
    /// participant is absent from video, even when there are no edit targets.
    Redact,
    /// Preserve the complete, unmodified media and transcript under restricted
    /// access. Re-plan after release. No drops or redactions while held.
    QuarantineRestrictedCopy,
}

/// Aggregate planned work only. Keep the SHA-256 commitment in an independent
/// immutable audit record. It is neither a signature nor evidence of execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditReceipt {
    pub disposition: Disposition,
    pub redaction_windows: usize,
    pub transcript_segments_to_drop: usize,
    pub media_segments_to_drop: usize,
    pub sha256: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    Transcript(RetentionError),
    Media(ManifestError),
    HoldMismatch,
    DurationMismatch,
    InvalidTimeline,
    ReceiptEncoding,
}

// Keep targets out of Debug output and the aggregate receipt.
pub struct ConsentWithdrawalPlan {
    edits: Edits,
    receipt: AuditReceipt,
}

impl ConsentWithdrawalPlan {
    /// Half-open absolute presentation times in microseconds, in playback order.
    pub fn redaction_windows(&self) -> &[Range<u64>] {
        &self.edits.windows
    }

    /// Zero-based rows to omit from the derivative transcript.
    pub fn transcript_segments_to_drop(&self) -> &[usize] {
        &self.edits.transcript_indices
    }

    /// Omit whole fragments from the derivative, including partial overlaps.
    pub fn media_sequences_to_drop(&self) -> &[u64] {
        &self.edits.media_sequences
    }

    pub fn receipt(&self) -> AuditReceipt {
        self.receipt
    }

    /// Compare a stored receipt against a fresh plan from trusted inputs.
    pub fn verify_receipt(&self, stored: &AuditReceipt) -> bool {
        self.receipt == *stored
    }
}

/// Transcript times are offsets from the first media PTS. As in retention,
/// silence is allowed, but overlapping or unordered transcript rows are invalid.
/// The authorization callback must return the live fence for this recording.
pub fn plan_consent_withdrawal(
    snapshot: RecordingSnapshot<'_>,
    now_secs: i64,
    media: &[Segment],
    authority: AuthorityKey,
    authorize: impl FnOnce(RecordingId) -> Option<ManifestFence>,
) -> Result<ConsentWithdrawalPlan, PlanError> {
    let recording = snapshot.recording;
    let ended_at_secs = snapshot.ended_at_secs;
    let duration_us = snapshot.duration_us;
    let hold = snapshot.hold;
    let rows = snapshot.segments;

    let manifest =
        build_segment_manifest(recording, authority, media, authorize).map_err(PlanError::Media)?;

    // Withdrawal never schedules retention expiry. Reuse the same roster,
    // hold and timeline validation, including for held and silent recordings.
    let retention = plan_transcript_retention(
        snapshot,
        RetentionPolicy {
            recording: Retention::Indefinite,
            transcript: Retention::Indefinite,
        },
        now_secs,
    )
    .map_err(PlanError::Transcript)?;
    if manifest.legal_hold_pinned() != (hold == LegalHold::Active) {
        return Err(PlanError::HoldMismatch);
    }
    if manifest.total_duration_us() != duration_us {
        return Err(PlanError::DurationMismatch);
    }
    drop(manifest);

    let disposition = match retention.summary().recording {
        Action::Hold => Disposition::QuarantineRestrictedCopy,
        Action::Redact => Disposition::Redact,
        Action::Retain => Disposition::Unchanged,
        Action::Purge => return Err(PlanError::InvalidTimeline),
    };
    let edits = if disposition == Disposition::Redact {
        Edits::redact(rows, retention.transcript_redactions(), media)?
    } else {
        Edits::default()
    };
    let canonical = edits
        .encode(recording, ended_at_secs, disposition, rows, media)
        .map_err(|_| PlanError::ReceiptEncoding)?;
    let sha256 =
        Digest::from_hex(&request_digest_v1(&canonical)).map_err(|_| PlanError::ReceiptEncoding)?;
    let receipt = AuditReceipt {
        disposition,
        redaction_windows: edits.windows.len(),
        transcript_segments_to_drop: edits.transcript_indices.len(),
        media_segments_to_drop: edits.media_sequences.len(),
        sha256,
    };
    Ok(ConsentWithdrawalPlan { edits, receipt })
}

#[derive(Default)]
struct Edits {
    windows: Vec<Range<u64>>,
    transcript_indices: Vec<usize>,
    media_sequences: Vec<u64>,
}

impl Edits {
    fn redact(
        rows: &[SpeakerSegment],
        indices: &[usize],
        media: &[Segment],
    ) -> Result<Self, PlanError> {
        let mut windows: Vec<Range<u64>> = Vec::new();
        let mut media_sequences = Vec::new();
        let origin = media.first().ok_or(PlanError::InvalidTimeline)?.pts_us;
        for &index in indices {
            let row = rows.get(index).ok_or(PlanError::InvalidTimeline)?;
            let start = origin
                .checked_add(row.start_us)
                .ok_or(PlanError::InvalidTimeline)?;
            let end = origin
                .checked_add(row.end_us)
                .ok_or(PlanError::InvalidTimeline)?;
            match windows.last_mut() {
                Some(last) if last.end == start => last.end = end,
                _ => windows.push(start..end),
            }
        }

        // Both inventories are ordered. A window can span many fragments,
        // and one fragment can intersect several windows but is dropped once.
        let mut pending = windows.iter().peekable();
        for segment in media {
            while pending
                .next_if(|window| window.end <= segment.pts_us)
                .is_some()
            {}
            let end = segment
                .pts_us
                .checked_add(segment.duration_us)
                .ok_or(PlanError::InvalidTimeline)?;
            if pending.peek().is_some_and(|window| window.start < end) {
                media_sequences.push(segment.sequence);
            }
        }
        Ok(Self {
            windows,
            transcript_indices: indices.to_vec(),
            media_sequences,
        })
    }

    // Versioned ASCII records. Only bounded decimal fields and validated
    // fixed-length hex enter this encoding. Never hash the roster or speech.
    fn encode(
        &self,
        recording: RecordingId,
        ended_at_secs: i64,
        disposition: Disposition,
        rows: &[SpeakerSegment],
        media: &[Segment],
    ) -> Result<String, std::fmt::Error> {
        let action = match disposition {
            Disposition::Unchanged => "unchanged",
            Disposition::Redact => "redact",
            Disposition::QuarantineRestrictedCopy => "quarantine",
        };
        let mut out = String::from("setjoin/recording/consent-withdrawal/v1\n");
        writeln!(out, "{} {ended_at_secs} {action}", recording.get())?;
        writeln!(
            out,
            "{} {} {}",
            self.windows.len(),
            self.transcript_indices.len(),
            self.media_sequences.len()
        )?;
        for row in rows {
            writeln!(out, "t {} {}", row.start_us, row.end_us)?;
        }
        for part in media {
            writeln!(
                out,
                "m {} {} {} {}",
                part.sequence, part.pts_us, part.duration_us, part.sha256
            )?;
        }
        for window in &self.windows {
            writeln!(out, "w {} {}", window.start, window.end)?;
        }
        for index in &self.transcript_indices {
            writeln!(out, "t- {index}")?;
        }
        for sequence in &self.media_sequences {
            writeln!(out, "m- {sequence}")?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transcript_retention_plan::{Consent, Participant, MAX_SEGMENTS};
    use setjoin_contracts::{
        authority::ResourceScope,
        ids::{ActorId, Generation, MeetingId},
    };
    use Consent::{Granted, Withdrawn};
    use LegalHold::{Active, Clear, Unknown};

    fn fence(hold: LegalHold) -> ManifestFence {
        ManifestFence {
            recording: RecordingId::new(71).unwrap(),
            authority: AuthorityKey {
                actor: ActorId::new(8).unwrap(),
                scope: ResourceScope::Meeting(MeetingId::new(9).unwrap()),
                generation: Generation(1),
            },
            hold,
        }
    }

    fn participant(id: i64, consent: Consent) -> Participant {
        Participant {
            actor: ActorId::new(id).unwrap(),
            consent,
            may_view: false,
        }
    }

    fn row(id: i64, start_us: u64, end_us: u64) -> SpeakerSegment {
        SpeakerSegment {
            speaker: ActorId::new(id).unwrap(),
            start_us,
            end_us,
        }
    }

    fn part(sequence: u64, pts_us: u64, duration_us: u64) -> Segment {
        Segment {
            sequence,
            pts_us,
            duration_us,
            sha256: "a".repeat(64),
        }
    }

    fn snapshot<'a>(
        hold: LegalHold,
        participants: &'a [Participant],
        segments: &'a [SpeakerSegment],
    ) -> RecordingSnapshot<'a> {
        RecordingSnapshot {
            recording: fence(hold).recording,
            ended_at_secs: 60,
            duration_us: 40,
            hold,
            participants,
            segments,
        }
    }

    fn plan(
        snapshot: RecordingSnapshot<'_>,
        media: &[Segment],
    ) -> Result<ConsentWithdrawalPlan, PlanError> {
        let current = fence(snapshot.hold);
        plan_consent_withdrawal(snapshot, 60, media, current.authority, |_| Some(current))
    }

    #[test]
    fn coalesces_adjacent_speech_and_drops_each_intersecting_fragment_once() -> Result<(), PlanError>
    {
        let roster = [
            participant(1, Withdrawn),
            participant(2, Withdrawn),
            participant(3, Granted),
        ];
        let rows = [
            row(3, 0, 10),
            row(1, 10, 11),
            row(2, 11, 12),
            row(3, 12, 13),
            row(1, 14, 30),
            row(3, 30, 40),
        ];
        let media = [
            part(7, 100, 10),
            part(8, 110, 10),
            part(9, 120, 10),
            part(10, 130, 10),
        ];
        let p = plan(snapshot(Clear, &roster, &rows), &media)?;
        assert_eq!(p.redaction_windows(), &[110..112, 114..130]);
        assert_eq!(p.transcript_segments_to_drop(), &[1, 2, 4]);
        assert_eq!(p.media_sequences_to_drop(), &[8, 9]);
        let receipt = p.receipt();
        assert_eq!(receipt.disposition, Disposition::Redact);
        assert_eq!(receipt.redaction_windows, 2);
        assert_eq!(receipt.transcript_segments_to_drop, 3);
        assert_eq!(receipt.media_segments_to_drop, 2);
        Ok(())
    }

    #[test]
    fn hold_quarantines_everything_until_a_fresh_clear_plan() -> Result<(), PlanError> {
        let roster = [participant(1, Withdrawn)];
        let rows = [row(1, 0, 40)];
        let media = [part(u64::MAX, u64::MAX - 40, 40)];
        let held = plan(snapshot(Active, &roster, &rows), &media)?;
        assert_eq!(
            held.receipt().disposition,
            Disposition::QuarantineRestrictedCopy
        );
        assert!(held.redaction_windows().is_empty());
        assert!(held.transcript_segments_to_drop().is_empty());
        assert!(held.media_sequences_to_drop().is_empty());
        assert_eq!(held.receipt().transcript_segments_to_drop, 0);
        assert_eq!(held.receipt().media_segments_to_drop, 0);
        let released = plan(snapshot(Clear, &roster, &rows), &media)?;
        assert_eq!(
            released.redaction_windows().first(),
            Some(&(u64::MAX - 40..u64::MAX))
        );
        assert_eq!(released.media_sequences_to_drop(), &[u64::MAX]);
        assert!(!released.verify_receipt(&held.receipt()));
        Ok(())
    }

    #[test]
    fn silent_withdrawal_still_blocks_unmodified_recording() -> Result<(), PlanError> {
        let media = [part(7, 0, 40)];
        let preview = |consent| plan(snapshot(Clear, &[participant(1, consent)], &[]), &media);
        let silent = preview(Withdrawn)?;
        assert_eq!(silent.receipt().disposition, Disposition::Redact);
        assert!(silent.redaction_windows().is_empty());
        assert!(silent.media_sequences_to_drop().is_empty());
        let clear = preview(Granted)?;
        assert_eq!(clear.receipt().disposition, Disposition::Unchanged);
        assert_ne!(clear.receipt().sha256, silent.receipt().sha256);
        Ok(())
    }

    #[test]
    fn receipt_ignores_actor_identity_and_withdrawn_speaker_count() -> Result<(), PlanError> {
        let media = [part(7, 0, 40)];
        let one = plan(
            snapshot(
                Clear,
                &[participant(1, Withdrawn)],
                &[row(1, 0, 10), row(1, 10, 20)],
            ),
            &media,
        )?;
        let two = plan(
            snapshot(
                Clear,
                &[participant(2, Withdrawn), participant(3, Withdrawn)],
                &[row(2, 0, 10), row(3, 10, 20)],
            ),
            &media,
        )?;
        assert_eq!(one.receipt(), two.receipt());
        Ok(())
    }

    #[test]
    fn receipt_binds_counts_targets_and_content_even_when_totals_match() -> Result<(), PlanError> {
        let roster = [participant(1, Withdrawn)];
        let rows = [row(1, 5, 9)];
        let media = [part(7, 100, 40)];
        let p = plan(snapshot(Clear, &roster, &rows), &media)?;
        let receipt = p.receipt();
        assert_eq!(
            receipt.sha256,
            Digest::from_hex("e77000b6120cee4abe7b80f5fea00fcf7e413cacc8e7a7ebce53df05e88cc559")
                .unwrap()
        );
        assert!(plan(snapshot(Clear, &roster, &rows), &media)?.verify_receipt(&receipt));
        assert!(!p.verify_receipt(&AuditReceipt {
            media_segments_to_drop: 0,
            ..receipt
        }));
        assert!(!p.verify_receipt(&AuditReceipt {
            sha256: Digest([0; 32]),
            ..receipt
        }));
        let shifted = plan(snapshot(Clear, &roster, &[row(1, 6, 9)]), &media)?;
        assert_ne!(shifted.receipt().sha256, receipt.sha256);
        let changed = Segment {
            sha256: "b".repeat(64),
            ..part(7, 100, 40)
        };
        assert!(!plan(snapshot(Clear, &roster, &rows), &[changed])?.verify_receipt(&receipt));
        Ok(())
    }

    #[test]
    fn denies_unauthorized_caller_before_validating_transcript_hold() {
        let current = fence(Clear);
        let mut checked_recording = None;
        let result = plan_consent_withdrawal(
            snapshot(Unknown, &[participant(1, Withdrawn)], &[]),
            60,
            &[part(7, 0, 40)],
            current.authority,
            |recording| {
                checked_recording = Some(recording);
                None
            },
        );
        assert_eq!(
            result.err(),
            Some(PlanError::Media(ManifestError::Unauthorized))
        );
        assert_eq!(checked_recording, Some(current.recording));
    }

    #[test]
    fn rejects_unknown_or_changed_hold_and_stale_authority() {
        let roster = [participant(1, Withdrawn)];
        let media = [part(7, 0, 40)];
        let check = |hold, live| {
            plan_consent_withdrawal(
                snapshot(hold, &roster, &[]),
                60,
                &media,
                fence(hold).authority,
                |_| live,
            )
            .err()
        };
        assert_eq!(
            check(Unknown, Some(fence(Clear))),
            Some(PlanError::Transcript(RetentionError::UnknownHold))
        );
        assert_eq!(
            check(Clear, Some(fence(Unknown))),
            Some(PlanError::Media(ManifestError::UnknownHold))
        );
        for (before, after) in [(Clear, Active), (Active, Clear)] {
            assert_eq!(
                check(before, Some(fence(after))),
                Some(PlanError::HoldMismatch)
            );
        }
        let mut stale = fence(Clear);
        stale.authority.generation = Generation(2);
        for live in [Some(stale), None] {
            assert_eq!(
                check(Clear, live),
                Some(PlanError::Media(ManifestError::Unauthorized))
            );
        }
    }

    #[test]
    fn invalid_or_oversized_transcript_fails_even_under_hold() {
        let a = participant(1, Withdrawn);
        let check = |roster: &[Participant], rows: &[SpeakerSegment]| {
            plan(snapshot(Active, roster, rows), &[part(7, 0, 40)]).err()
        };
        for (roster, rows, error) in [
            (&[a, a][..], &[][..], RetentionError::DuplicateParticipant),
            (
                &[participant(1, Consent::Unknown)],
                &[],
                RetentionError::UnknownConsent,
            ),
            (&[a], &[row(2, 0, 1)], RetentionError::UnknownSpeaker),
            (
                &[a],
                &[row(1, 0, 2), row(1, 1, 3)],
                RetentionError::InvalidSegmentRange,
            ),
            (&[a], &[row(1, 39, 41)], RetentionError::InvalidSegmentRange),
        ] {
            assert_eq!(check(roster, rows), Some(PlanError::Transcript(error)));
        }
        let oversized = vec![row(1, 0, 1); MAX_SEGMENTS + 1];
        assert_eq!(
            check(&[a], &oversized),
            Some(PlanError::Transcript(RetentionError::TooManySegments))
        );
    }

    #[test]
    fn incomplete_discontinuous_or_overflowing_media_never_yields_edits() {
        let roster = [participant(1, Withdrawn)];
        let rows = [row(1, 0, 40)];
        let check = |media: &[Segment]| plan(snapshot(Clear, &roster, &rows), media).err();
        assert_eq!(check(&[]), Some(PlanError::Media(ManifestError::Empty)));
        assert_eq!(check(&[part(1, 0, 39)]), Some(PlanError::DurationMismatch));
        assert_eq!(
            check(&[part(1, 0, 20), part(2, 21, 20)]),
            Some(PlanError::Media(ManifestError::InvalidPts { index: 1 }))
        );
        assert_eq!(
            check(&[part(1, u64::MAX - 39, 40)]),
            Some(PlanError::Media(ManifestError::InvalidPts { index: 0 }))
        );
    }
}
