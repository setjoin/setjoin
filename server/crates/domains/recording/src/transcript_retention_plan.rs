//! Retention previews for Meet recordings, transcripts and compliance records.
//! Supply a complete, trusted snapshot, including current grants, consent and
//! all applicable holds. Recheck these facts and the exact artifact versions
//! at use time, under the writer's fence for mutations.
//! This module accepts no transcript text and performs no storage operations.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Digest, RecordingId};
use std::collections::BTreeMap;

pub const MAX_PARTICIPANTS: usize = 500;
pub const MAX_SEGMENTS: usize = 100_000;
const SECONDS_PER_DAY: i64 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegalHold {
    Unknown,
    /// Every applicable hold has been checked and none is active.
    Clear,
    /// Protects both originals in a playback snapshot, or the specified artifact
    /// in a migration inventory.
    Active,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Consent {
    Unknown,
    Granted,
    Withdrawn,
}

#[derive(Clone, Copy)]
pub struct Participant {
    pub actor: ActorId,
    pub consent: Consent,
    /// Current playback grant, independent of consent to be recorded.
    pub may_view: bool,
}

/// Half-open interval on the recording clock. Silence may separate segments.
#[derive(Clone, Copy)]
pub struct SpeakerSegment {
    pub speaker: ActorId,
    pub start_us: u64,
    pub end_us: u64,
}

pub struct RecordingSnapshot<'a> {
    pub recording: RecordingId,
    pub ended_at_secs: i64,
    pub duration_us: u64,
    pub hold: LegalHold,
    pub participants: &'a [Participant],
    pub segments: &'a [SpeakerSegment],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retention {
    Indefinite,
    Days(i64),
}

impl Retention {
    fn action(self, start_secs: i64, hold: LegalHold, now_secs: i64) -> Result<Action, PlanError> {
        let expired = match self {
            Self::Indefinite => false,
            Self::Days(days) if days <= 0 => return Err(PlanError::InvalidRetention),
            Self::Days(days) => {
                let deadline = days
                    .checked_mul(SECONDS_PER_DAY)
                    .and_then(|secs| start_secs.checked_add(secs))
                    .ok_or(PlanError::TimestampOverflow)?;
                now_secs >= deadline
            }
        };
        match hold {
            LegalHold::Unknown => Err(PlanError::UnknownHold),
            LegalHold::Active => Ok(Action::Hold),
            LegalHold::Clear if expired => Ok(Action::Purge),
            LegalHold::Clear => Ok(Action::Retain),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub recording: Retention,
    pub transcript: Retention,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Retain,
    /// Withhold the original pending redaction.
    Redact,
    /// Preserve unchanged and restrict ordinary participant access.
    Hold,
    Purge,
}

/// Aggregate only. Identities, offsets and redaction targets stay out of logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionSummary {
    pub recording: Action,
    pub transcript: Action,
    pub segments_to_purge: usize,
    pub segments_on_hold: usize,
    pub segments_to_redact: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    UnknownHold,
    InvalidRecordingTime,
    InvalidRetention,
    TimestampOverflow,
    InvalidParticipantCount,
    DuplicateParticipant,
    UnknownConsent,
    TooManySegments,
    UnknownSpeaker,
    InvalidSegmentRange,
}

pub struct TranscriptRetentionPlan {
    recording: RecordingId,
    roster: BTreeMap<ActorId, Participant>,
    segment_count: usize,
    redactions: Vec<usize>,
    summary: RetentionSummary,
}

impl TranscriptRetentionPlan {
    pub fn summary(&self) -> RetentionSummary {
        self.summary
    }

    /// Zero-based indices into the exact input transcript, in playback order.
    /// No edits are scheduled against held or purge-bound originals.
    pub fn transcript_redactions(&self) -> &[usize] {
        &self.redactions
    }

    fn viewer(&self, recording: RecordingId, actor: ActorId) -> bool {
        recording == self.recording
            && self
                .roster
                .get(&actor)
                .is_some_and(|p| p.may_view && p.consent == Consent::Granted)
    }

    /// A withdrawn participant may appear on video even if they never spoke.
    pub fn can_play_recording(&self, recording: RecordingId, actor: ActorId) -> bool {
        self.viewer(recording, actor) && self.summary.recording == Action::Retain
    }

    /// Check each segment separately when rendering a filtered transcript.
    pub fn can_read_segment(&self, recording: RecordingId, actor: ActorId, index: usize) -> bool {
        self.viewer(recording, actor)
            && index < self.segment_count
            && matches!(self.summary.transcript, Action::Retain | Action::Redact)
            && self.redactions.binary_search(&index).is_err()
    }
}

/// Both retention periods run from capture end in Unix seconds. Expiry is
/// inclusive. Re-plan on hold release using the original end time.
pub fn plan_transcript_retention(
    snapshot: RecordingSnapshot<'_>,
    policy: RetentionPolicy,
    now_secs: i64,
) -> Result<TranscriptRetentionPlan, PlanError> {
    if snapshot.duration_us == 0 || !(0..=now_secs).contains(&snapshot.ended_at_secs) {
        return Err(PlanError::InvalidRecordingTime);
    }
    if !(1..=MAX_PARTICIPANTS).contains(&snapshot.participants.len()) {
        return Err(PlanError::InvalidParticipantCount);
    }
    let segment_count = snapshot.segments.len();
    if segment_count > MAX_SEGMENTS {
        return Err(PlanError::TooManySegments);
    }
    let action = |period: Retention| period.action(snapshot.ended_at_secs, snapshot.hold, now_secs);
    let mut recording = action(policy.recording)?;
    let mut transcript = action(policy.transcript)?;

    let mut roster = BTreeMap::new();
    for &participant in snapshot.participants {
        if participant.consent == Consent::Unknown {
            return Err(PlanError::UnknownConsent);
        }
        if roster.insert(participant.actor, participant).is_some() {
            return Err(PlanError::DuplicateParticipant);
        }
        if recording == Action::Retain && participant.consent == Consent::Withdrawn {
            recording = Action::Redact;
        }
    }

    let mut redactions = Vec::new();
    let mut cursor = 0;
    for (index, segment) in snapshot.segments.iter().enumerate() {
        if segment.start_us < cursor
            || segment.start_us >= segment.end_us
            || segment.end_us > snapshot.duration_us
        {
            return Err(PlanError::InvalidSegmentRange);
        }
        cursor = segment.end_us;
        let speaker = roster
            .get(&segment.speaker)
            .ok_or(PlanError::UnknownSpeaker)?;
        if transcript == Action::Retain && speaker.consent == Consent::Withdrawn {
            redactions.push(index);
        }
    }

    if !redactions.is_empty() {
        transcript = Action::Redact;
    }
    let summary = RetentionSummary {
        recording,
        transcript,
        segments_to_purge: if transcript == Action::Purge {
            segment_count
        } else {
            0
        },
        segments_on_hold: if transcript == Action::Hold {
            segment_count
        } else {
            0
        },
        segments_to_redact: redactions.len(),
    };
    Ok(TranscriptRetentionPlan {
        recording: snapshot.recording,
        roster,
        segment_count,
        redactions,
        summary,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactClass {
    Recording,
    Transcript,
    ComplianceRecord,
}

/// Named slots require a complete inventory, even for identical content.
#[derive(Clone, Copy)]
pub struct MigrationArtifacts<T> {
    pub recording: T,
    pub transcript: T,
    pub compliance_record: T,
}

/// Trusted inventory entry. Include inherited holds on each applicable artifact.
#[derive(Clone, Copy)]
pub struct ArtifactSnapshot {
    pub tenant_id: i64,
    pub recording: RecordingId,
    pub class: ArtifactClass,
    pub sha256: Digest,
    pub hold: LegalHold,
}

#[derive(Clone, Copy)]
pub struct ArtifactMigration {
    pub source: ArtifactSnapshot,
    /// Independently measured destination. Use None for failed or missing copies.
    pub destination: Option<ArtifactSnapshot>,
    /// Original policy clock in Unix seconds. Migration never restarts it.
    pub retention_start_secs: i64,
    pub retention: Retention,
}

#[derive(Clone, Copy)]
pub struct MigrationDecision {
    /// Exact identity with the union of source and destination holds.
    pub artifact: ArtifactSnapshot,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationError {
    MissingDestination(ArtifactClass),
    ScopeMismatch(ArtifactClass),
    ClassMismatch(ArtifactClass),
    InvalidChecksum(ArtifactClass),
    Retention(ArtifactClass, PlanError),
}

/// Preview logical retention for one authenticated tenant and recording.
/// Any failed verification rejects the entire preview with the affected slot.
/// A hold stays with its own artifact and vetoes purge across the inventory.
/// Recheck every binding, hold and policy under the writer's fence before use.
pub fn plan_migration_retention(
    tenant_id: i64,
    recording: RecordingId,
    artifacts: &MigrationArtifacts<ArtifactMigration>,
    now_secs: i64,
) -> Result<MigrationArtifacts<MigrationDecision>, MigrationError> {
    let plan = |class, migration: &ArtifactMigration| {
        let source = migration.source;
        let destination = migration
            .destination
            .ok_or(MigrationError::MissingDestination(class))?;
        for entry in [source, destination] {
            if tenant_id <= 0 || entry.tenant_id != tenant_id || entry.recording != recording {
                return Err(MigrationError::ScopeMismatch(class));
            }
            if entry.class != class {
                return Err(MigrationError::ClassMismatch(class));
            }
        }
        if source.sha256.0 == [0; 32] || destination.sha256 != source.sha256 {
            return Err(MigrationError::InvalidChecksum(class));
        }
        if !(0..=now_secs).contains(&migration.retention_start_secs) {
            return Err(MigrationError::Retention(
                class,
                PlanError::InvalidRecordingTime,
            ));
        }
        let hold = match (source.hold, destination.hold) {
            (LegalHold::Active, _) | (_, LegalHold::Active) => LegalHold::Active,
            (LegalHold::Clear, LegalHold::Clear) => LegalHold::Clear,
            _ => LegalHold::Unknown,
        };
        let action = migration
            .retention
            .action(migration.retention_start_secs, hold, now_secs)
            .map_err(|error| MigrationError::Retention(class, error))?;
        Ok(MigrationDecision {
            artifact: ArtifactSnapshot { hold, ..source },
            action,
        })
    };
    let mut decisions = MigrationArtifacts {
        recording: plan(ArtifactClass::Recording, &artifacts.recording)?,
        transcript: plan(ArtifactClass::Transcript, &artifacts.transcript)?,
        compliance_record: plan(
            ArtifactClass::ComplianceRecord,
            &artifacts.compliance_record,
        )?,
    };
    let slots = [
        &mut decisions.recording,
        &mut decisions.transcript,
        &mut decisions.compliance_record,
    ];
    if slots.iter().any(|slot| slot.action == Action::Hold) {
        for slot in slots {
            if slot.action == Action::Purge {
                slot.action = Action::Retain;
            }
        }
    }
    Ok(decisions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Hold, Purge, Redact, Retain};
    use Consent::{Granted, Withdrawn};
    use Retention::{Days, Indefinite};

    const POLICY: RetentionPolicy = RetentionPolicy {
        recording: Days(2),
        transcript: Days(1),
    };

    fn participant(id: i64, consent: Consent) -> Participant {
        Participant {
            actor: ActorId::new(id).unwrap(),
            consent,
            may_view: true,
        }
    }

    fn segment(who: Participant, start_us: u64, end_us: u64) -> SpeakerSegment {
        SpeakerSegment {
            speaker: who.actor,
            start_us,
            end_us,
        }
    }

    fn snapshot<'a>(
        participants: &'a [Participant],
        segments: &'a [SpeakerSegment],
    ) -> RecordingSnapshot<'a> {
        RecordingSnapshot {
            recording: RecordingId::new(987654).unwrap(),
            ended_at_secs: 100,
            duration_us: 50,
            hold: LegalHold::Clear,
            participants,
            segments,
        }
    }

    fn migrations() -> MigrationArtifacts<ArtifactMigration> {
        let entry = |class, byte, retention_start_secs, retention| {
            let source = ArtifactSnapshot {
                tenant_id: 7,
                recording: RecordingId::new(71).unwrap(),
                class,
                sha256: Digest([byte; 32]),
                hold: LegalHold::Clear,
            };
            ArtifactMigration {
                source,
                destination: Some(source),
                retention_start_secs,
                retention,
            }
        };
        MigrationArtifacts {
            recording: entry(ArtifactClass::Recording, 1, 100, Days(2)),
            transcript: entry(ArtifactClass::Transcript, 2, 100, Days(1)),
            compliance_record: entry(ArtifactClass::ComplianceRecord, 3, 200, Days(2)),
        }
    }

    fn migrate(
        artifacts: &MigrationArtifacts<ArtifactMigration>,
        now: i64,
    ) -> Result<MigrationArtifacts<MigrationDecision>, MigrationError> {
        plan_migration_retention(7, RecordingId::new(71).unwrap(), artifacts, now)
    }

    #[test]
    fn migration_uses_each_original_clock_policy_and_checksum() -> Result<(), MigrationError> {
        let mut entries = migrations();
        for (now, expected) in [
            (86_499, [Retain, Retain, Retain]),
            (86_500, [Retain, Purge, Retain]),
            (172_900, [Purge, Purge, Retain]),
            (173_000, [Purge, Purge, Purge]),
        ] {
            let plan = migrate(&entries, now)?;
            let slots = [plan.recording, plan.transcript, plan.compliance_record];
            assert_eq!(slots.map(|slot| slot.action), expected);
            assert_eq!(
                slots.map(|slot| slot.artifact.sha256),
                [1, 2, 3].map(|b| Digest([b; 32]))
            );
        }
        entries.compliance_record.retention = Indefinite;
        assert_eq!(
            migrate(&entries, i64::MAX)?.compliance_record.action,
            Retain
        );
        Ok(())
    }

    #[test]
    fn every_migration_hold_vetoes_purge_without_transferring_holds() -> Result<(), MigrationError>
    {
        use LegalHold::{Active, Clear};
        // Two bits per class, one for each side of the migration.
        for mask in 0..64 {
            let mut entries = migrations();
            let set_holds = |entry: &mut ArtifactMigration, bits: i32| {
                entry.source.hold = if bits & 1 != 0 { Active } else { Clear };
                entry.destination.as_mut().unwrap().hold =
                    if bits & 2 != 0 { Active } else { Clear };
            };
            set_holds(&mut entries.recording, mask);
            set_holds(&mut entries.transcript, mask >> 2);
            set_holds(&mut entries.compliance_record, mask >> 4);
            let plan = migrate(&entries, i64::MAX)?;
            for (slot, bits) in [
                (plan.recording, 0b000011),
                (plan.transcript, 0b001100),
                (plan.compliance_record, 0b110000),
            ] {
                let held = mask & bits != 0;
                assert_eq!(slot.artifact.hold, if held { Active } else { Clear });
                let expected = if held {
                    Hold
                } else if mask == 0 {
                    Purge
                } else {
                    Retain
                };
                assert_eq!(slot.action, expected, "hold mask {mask}");
            }
        }
        Ok(())
    }

    #[test]
    fn migration_requires_positive_authenticated_scope_on_both_copies() {
        let recording = RecordingId::new(71).unwrap();
        let mut entries = migrations();
        for tenant in [0, -1, 8] {
            let mut inventory = migrations();
            if tenant <= 0 {
                inventory.recording.source.tenant_id = tenant;
                inventory.recording.destination = Some(inventory.recording.source);
            }
            assert_eq!(
                plan_migration_retention(tenant, recording, &inventory, i64::MAX).err(),
                Some(MigrationError::ScopeMismatch(ArtifactClass::Recording))
            );
        }
        let wrong_scope = Some(MigrationError::ScopeMismatch(ArtifactClass::Transcript));
        entries.transcript.source.tenant_id = 8;
        assert_eq!(migrate(&entries, i64::MAX).err(), wrong_scope);
        entries = migrations();
        entries.transcript.destination.as_mut().unwrap().tenant_id = 8;
        assert_eq!(migrate(&entries, i64::MAX).err(), wrong_scope);
        entries = migrations();
        entries.transcript.destination.as_mut().unwrap().recording = RecordingId::new(72).unwrap();
        assert_eq!(migrate(&entries, i64::MAX).err(), wrong_scope);
    }

    #[test]
    fn failed_migration_never_borrows_another_class_or_checksum() {
        use ArtifactClass::{ComplianceRecord, Recording, Transcript};
        for class in [Recording, Transcript, ComplianceRecord] {
            let mut entries = migrations();
            let slot = match class {
                Recording => &mut entries.recording,
                Transcript => &mut entries.transcript,
                ComplianceRecord => &mut entries.compliance_record,
            };
            slot.destination = None;
            assert_eq!(
                migrate(&entries, i64::MAX).err(),
                Some(MigrationError::MissingDestination(class))
            );
        }
        let mut entries = migrations();
        // Identical bytes still cannot satisfy another class's migration.
        entries.compliance_record.destination = Some(ArtifactSnapshot {
            class: Transcript,
            ..entries.compliance_record.source
        });
        assert_eq!(
            migrate(&entries, i64::MAX).err(),
            Some(MigrationError::ClassMismatch(ComplianceRecord))
        );
        entries = migrations();
        entries.transcript.destination.as_mut().unwrap().sha256 = entries.recording.source.sha256;
        assert_eq!(
            migrate(&entries, i64::MAX).err(),
            Some(MigrationError::InvalidChecksum(Transcript))
        );
        entries = migrations();
        entries.recording.source.sha256 = Digest([0; 32]);
        entries.recording.destination = Some(entries.recording.source);
        assert_eq!(
            migrate(&entries, i64::MAX).err(),
            Some(MigrationError::InvalidChecksum(Recording))
        );
    }

    #[test]
    fn migration_hold_requires_two_clear_facts_or_preserves_an_active_hold(
    ) -> Result<(), MigrationError> {
        use LegalHold::{Active, Clear, Unknown};
        for (source, destination) in [(Unknown, Clear), (Clear, Unknown), (Unknown, Unknown)] {
            let mut entries = migrations();
            entries.transcript.source.hold = source;
            entries.transcript.destination.as_mut().unwrap().hold = destination;
            assert_eq!(
                migrate(&entries, i64::MAX).err(),
                Some(MigrationError::Retention(
                    ArtifactClass::Transcript,
                    PlanError::UnknownHold
                ))
            );
        }
        for (source, destination) in [(Active, Unknown), (Unknown, Active)] {
            let mut entries = migrations();
            entries.transcript.source.hold = source;
            entries.transcript.destination.as_mut().unwrap().hold = destination;
            assert_eq!(migrate(&entries, i64::MAX)?.transcript.action, Hold);
        }
        Ok(())
    }

    #[test]
    fn migration_rejects_invalid_windows_even_when_held() {
        let error = |reason| {
            Some(MigrationError::Retention(
                ArtifactClass::ComplianceRecord,
                reason,
            ))
        };
        let mut entries = migrations();
        entries.compliance_record.source.hold = LegalHold::Active;
        for (start, days, now, reason) in [
            (-1, 1, 200, PlanError::InvalidRecordingTime),
            (201, 1, 200, PlanError::InvalidRecordingTime),
            (200, 0, 200, PlanError::InvalidRetention),
            (200, -1, 200, PlanError::InvalidRetention),
            (200, i64::MAX, 200, PlanError::TimestampOverflow),
            (i64::MAX, 1, i64::MAX, PlanError::TimestampOverflow),
        ] {
            entries.compliance_record.retention_start_secs = start;
            entries.compliance_record.retention = Days(days);
            assert_eq!(migrate(&entries, now).err(), error(reason));
        }
    }

    #[test]
    fn independent_inclusive_deadlines_and_indefinite_retention() -> Result<(), PlanError> {
        let p = participant(1, Granted);
        let rows = [segment(p, 0, 50)];
        for (now, recording, transcript) in [
            (86_499, Retain, Retain),
            (86_500, Retain, Purge),
            (172_900, Purge, Purge),
        ] {
            let plan = plan_transcript_retention(snapshot(&[p], &rows), POLICY, now)?;
            assert_eq!(plan.summary().recording, recording);
            assert_eq!(plan.summary().transcript, transcript);
            assert_eq!(
                plan.summary().segments_to_purge,
                usize::from(transcript == Purge)
            );
            assert_eq!(
                plan.can_play_recording(plan.recording, p.actor),
                recording == Retain
            );
            assert_eq!(
                plan.can_read_segment(plan.recording, p.actor, 0),
                transcript == Retain
            );
            assert!(plan.transcript_redactions().is_empty());
        }
        let policy = RetentionPolicy {
            transcript: Indefinite,
            ..POLICY
        };
        let plan = plan_transcript_retention(snapshot(&[p], &rows), policy, i64::MAX)?;
        assert_eq!(plan.summary().recording, Purge);
        assert!(plan.can_read_segment(plan.recording, p.actor, 0));
        Ok(())
    }

    #[test]
    fn hold_vetoes_both_expiry_and_withdrawal_edits_until_release() -> Result<(), PlanError> {
        let viewer = participant(1, Granted);
        let speaker = participant(2, Withdrawn);
        let roster = [viewer, speaker];
        let rows = [segment(speaker, 0, 10), segment(viewer, 10, 20)];
        for now in [100, 86_500, 172_900] {
            let held = RecordingSnapshot {
                hold: LegalHold::Active,
                ..snapshot(&roster, &rows)
            };
            let plan = plan_transcript_retention(held, POLICY, now)?;
            assert_eq!(
                plan.summary(),
                RetentionSummary {
                    recording: Hold,
                    transcript: Hold,
                    segments_on_hold: 2,
                    segments_to_purge: 0,
                    segments_to_redact: 0,
                }
            );
            assert!(plan.transcript_redactions().is_empty());
            assert!(!plan.can_play_recording(plan.recording, viewer.actor));
            assert!(!plan.can_read_segment(plan.recording, viewer.actor, 1));
        }
        let released = plan_transcript_retention(snapshot(&roster, &rows), POLICY, 86_500)?;
        assert_eq!(released.summary().recording, Redact);
        assert_eq!(released.summary().transcript, Purge);
        assert_eq!(released.summary().segments_to_purge, 2);
        assert!(released.transcript_redactions().is_empty());
        let overdue = plan_transcript_retention(snapshot(&roster, &rows), POLICY, 172_900)?;
        assert_eq!(overdue.summary().recording, Purge);
        assert_eq!(overdue.summary().transcript, Purge);
        Ok(())
    }

    #[test]
    fn withdrawal_filters_every_affected_segment_and_blocks_raw_playback() -> Result<(), PlanError>
    {
        let a = participant(1, Granted);
        let b = participant(2, Withdrawn);
        let c = participant(3, Withdrawn);
        let rows = [
            segment(b, 0, 10),
            segment(a, 10, 20),
            segment(c, 30, 40),
            segment(b, 40, 50),
        ];
        let plan = plan_transcript_retention(snapshot(&[a, b, c], &rows), POLICY, 100)?;
        let id = plan.recording;
        assert_eq!(plan.summary().recording, Redact);
        assert_eq!(plan.summary().transcript, Redact);
        assert_eq!(plan.summary().segments_to_redact, 3);
        assert_eq!(plan.transcript_redactions(), &[0, 2, 3]);
        assert!(!plan.can_play_recording(id, a.actor));
        assert!(plan.can_read_segment(id, a.actor, 1));
        assert!(!plan.can_read_segment(id, b.actor, 1));
        for index in [0, 2, 3, 4, usize::MAX] {
            assert!(!plan.can_read_segment(id, a.actor, index));
        }
        let silent =
            plan_transcript_retention(snapshot(&[a, b], &[segment(a, 0, 10)]), POLICY, 100)?;
        assert_eq!(silent.summary().recording, Redact);
        assert_eq!(silent.summary().transcript, Retain);
        assert!(silent.transcript_redactions().is_empty());
        Ok(())
    }

    #[test]
    fn access_requires_the_exact_recording_and_a_current_participant_grant() -> Result<(), PlanError>
    {
        let a = participant(1, Granted);
        let b = Participant {
            may_view: false,
            ..participant(2, Granted)
        };
        let outsider = participant(3, Granted);
        let plan = plan_transcript_retention(snapshot(&[a, b], &[segment(b, 0, 10)]), POLICY, 100)?;
        let id = plan.recording;
        assert!(plan.can_play_recording(id, a.actor));
        assert!(plan.can_read_segment(id, a.actor, 0));
        for (target, actor) in [
            (RecordingId::new(2).unwrap(), a.actor),
            (id, b.actor),
            (id, outsider.actor),
        ] {
            assert!(!plan.can_play_recording(target, actor));
            assert!(!plan.can_read_segment(target, actor, 0));
        }
        Ok(())
    }

    #[test]
    fn unknown_or_ambiguous_facts_never_yield_a_plan_even_when_due() {
        let a = participant(1, Granted);
        let b = participant(2, Withdrawn);
        fn check(s: RecordingSnapshot<'_>) -> Option<PlanError> {
            plan_transcript_retention(s, POLICY, i64::MAX).err()
        }
        assert_eq!(
            check(RecordingSnapshot {
                hold: LegalHold::Unknown,
                ..snapshot(&[a], &[])
            }),
            Some(PlanError::UnknownHold)
        );
        assert_eq!(
            check(snapshot(&[], &[])),
            Some(PlanError::InvalidParticipantCount)
        );
        assert_eq!(
            check(snapshot(&[a, participant(1, Withdrawn)], &[])),
            Some(PlanError::DuplicateParticipant)
        );
        assert_eq!(
            check(snapshot(&[participant(1, Consent::Unknown)], &[])),
            Some(PlanError::UnknownConsent)
        );
        assert_eq!(
            check(snapshot(&[a], &[segment(a, 0, 1), segment(b, 1, 2)])),
            Some(PlanError::UnknownSpeaker)
        );
    }

    #[test]
    fn rejects_empty_reversed_overlapping_regressing_or_out_of_window_segments() {
        let a = participant(1, Granted);
        let b = participant(2, Withdrawn);
        for (start, end) in [(20, 20), (30, 20), (19, 30), (10, 20), (0, 5), (20, 51)] {
            let rows = [segment(b, 10, 20), segment(a, start, end)];
            assert_eq!(
                plan_transcript_retention(snapshot(&[a, b], &rows), POLICY, 100).err(),
                Some(PlanError::InvalidSegmentRange)
            );
        }
    }

    #[test]
    fn rejects_bad_clocks_and_both_deadline_overflows() {
        let roster = [participant(1, Granted)];
        let base = || snapshot(&roster, &[]);
        for (ended_at_secs, duration_us) in [(-1, 1), (101, 1), (100, 0)] {
            let s = RecordingSnapshot {
                ended_at_secs,
                duration_us,
                ..base()
            };
            assert_eq!(
                plan_transcript_retention(s, POLICY, 100).err(),
                Some(PlanError::InvalidRecordingTime)
            );
        }
        for days in [0, -1] {
            let policy = RetentionPolicy {
                transcript: Days(days),
                ..POLICY
            };
            assert_eq!(
                plan_transcript_retention(base(), policy, 100).err(),
                Some(PlanError::InvalidRetention)
            );
        }
        let policy = RetentionPolicy {
            recording: Days(i64::MAX),
            ..POLICY
        };
        assert_eq!(
            plan_transcript_retention(base(), policy, 100).err(),
            Some(PlanError::TimestampOverflow)
        );
        let late = RecordingSnapshot {
            ended_at_secs: i64::MAX,
            ..base()
        };
        assert_eq!(
            plan_transcript_retention(late, POLICY, i64::MAX).err(),
            Some(PlanError::TimestampOverflow)
        );
    }

    #[test]
    fn bounds_apply_before_filtering_or_deduplication() -> Result<(), PlanError> {
        let mut roster: Vec<_> = (1..=i64::try_from(MAX_PARTICIPANTS).unwrap())
            .map(|id| participant(id, Withdrawn))
            .collect();
        let p = participant(1, Withdrawn);
        let mut rows: Vec<_> = (0..u64::try_from(MAX_SEGMENTS).unwrap())
            .map(|i| segment(p, i, i.checked_add(1).unwrap()))
            .collect();
        let s = RecordingSnapshot {
            duration_us: u64::MAX,
            ..snapshot(&roster, &rows)
        };
        let plan = plan_transcript_retention(s, POLICY, 100)?;
        assert_eq!(plan.transcript_redactions().len(), MAX_SEGMENTS);
        rows.push(segment(p, 0, 1));
        assert_eq!(
            plan_transcript_retention(snapshot(&roster, &rows), POLICY, 100).err(),
            Some(PlanError::TooManySegments)
        );
        roster.push(p);
        assert_eq!(
            plan_transcript_retention(snapshot(&roster, &[]), POLICY, 100).err(),
            Some(PlanError::InvalidParticipantCount)
        );
        Ok(())
    }

    #[test]
    fn purge_and_hold_summaries_are_independent_of_identities_and_offsets() -> Result<(), PlanError>
    {
        for hold in [LegalHold::Active, LegalHold::Clear] {
            let summary = |id, start| {
                let p = participant(id, Granted);
                let plan = plan_transcript_retention(
                    RecordingSnapshot {
                        recording: RecordingId::new(id).unwrap(),
                        hold,
                        ..snapshot(&[p], &[segment(p, start, 50)])
                    },
                    POLICY,
                    i64::MAX,
                )?;
                Ok(plan.summary())
            };
            assert_eq!(summary(123456, 0)?, summary(345678, 49)?);
        }
        Ok(())
    }
}
