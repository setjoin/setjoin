//! Exercise cutover, retention and viewer checks against the same split inventory.

use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::request_digest_v1,
    ids::{ActorId, Digest, Generation, MailboxId, MeetingId, RecordingId, VersionId},
};
use setjoin_recording::{
    split_migration_manifest_guard::{
        manifest_sha256, verify_split_migration_manifest as verify, ManifestEntry, ManifestError,
        MigrationAccess, MigrationGrant, MigrationScope, SplitManifest,
    },
    transcript_redact_plan::{
        plan_transcript_excerpts, ExcerptRequest, ExcerptSnapshot, PlanError as ExcerptError,
        TranscriptSegment, TranscriptSnapshot,
    },
    transcript_retention_plan::{
        plan_migration_retention, plan_transcript_retention, Action, ArtifactClass,
        ArtifactMigration, ArtifactSnapshot, Consent, LegalHold, MigrationArtifacts,
        MigrationError, Participant, PlanError, RecordingSnapshot, Retention, RetentionPolicy,
        SpeakerSegment,
    },
};
use ArtifactClass::{ComplianceRecord, Recording, Transcript};
use LegalHold::{Active, Clear, Unknown};

const END: i64 = 1_000;
const DAY: i64 = 86_400;
const LINE: &str = "Agenda";
const POLICY: RetentionPolicy = RetentionPolicy {
    recording: Retention::Days(2),
    transcript: Retention::Days(1),
};

fn grant() -> MigrationGrant {
    MigrationGrant {
        scope: MigrationScope {
            tenant_id: 3,
            mailbox: MailboxId::new(5).unwrap(),
            company_id: 7,
            recording: RecordingId::new(11).unwrap(),
        },
        actor: ActorId::new(13).unwrap(),
        access: MigrationAccess::Granted(Generation(17)),
    }
}

fn inventory(scope: MigrationScope) -> SplitManifest {
    // These ASCII fixtures contain no characters escaped by request_digest_v1.
    let entry = |class, version, payload| ManifestEntry {
        scope,
        class,
        version: VersionId::new(version).unwrap(),
        sha256: Digest::from_hex(&request_digest_v1(payload)).unwrap(),
        hold: Clear,
    };
    SplitManifest {
        recording: entry(Recording, 101, "frame 1"),
        transcript: entry(Transcript, 202, LINE),
        compliance_record: entry(ComplianceRecord, 303, "holds clear"),
    }
}

fn snapshot(entry: ManifestEntry) -> ArtifactSnapshot {
    ArtifactSnapshot {
        tenant_id: entry.scope.tenant_id,
        recording: entry.scope.recording,
        class: entry.class,
        sha256: entry.sha256,
        hold: entry.hold,
    }
}

fn migrations(source: SplitManifest, copy: SplitManifest) -> MigrationArtifacts<ArtifactMigration> {
    let pair = |original, measured, retention| ArtifactMigration {
        source: snapshot(original),
        destination: Some(snapshot(measured)),
        retention_start_secs: END,
        retention,
    };
    MigrationArtifacts {
        recording: pair(source.recording, copy.recording, POLICY.recording),
        transcript: pair(source.transcript, copy.transcript, POLICY.transcript),
        compliance_record: pair(
            source.compliance_record,
            copy.compliance_record,
            Retention::Indefinite,
        ),
    }
}

#[test]
fn verified_split_preserves_each_digest_and_original_expiry() {
    let grant = grant();
    let scope = grant.scope;
    let source = inventory(scope);
    let copy = inventory(scope);
    // Independent SHA-256 of the v1 inventory, including its final LF.
    let saved =
        Digest::from_hex("0f0fdc0a1cd48e32e656c5d75b5c44978eefa8be84a587bf5563e657e1ee9f7b")
            .unwrap();
    assert_eq!(manifest_sha256(&grant, &source), Ok(saved));
    assert_eq!(verify(&grant, &source, &copy, saved), Ok(()));

    let artifacts = migrations(source, copy);
    for (age, media, text) in [
        (DAY - 1, Action::Retain, Action::Retain),
        (DAY, Action::Retain, Action::Purge),
        (2 * DAY, Action::Purge, Action::Purge),
    ] {
        let plan =
            plan_migration_retention(scope.tenant_id, scope.recording, &artifacts, END + age)
                .unwrap();
        for (decision, entry, action) in [
            (plan.recording, source.recording, media),
            (plan.transcript, source.transcript, text),
            (
                plan.compliance_record,
                source.compliance_record,
                Action::Retain,
            ),
        ] {
            assert_eq!(decision.artifact.class, entry.class);
            assert_eq!(decision.artifact.sha256, entry.sha256);
            assert_eq!(decision.action, action, "{:?} at age {age}", entry.class);
        }
    }
}

#[test]
fn compliance_hold_vetoes_purge_even_while_copies_disagree() {
    let grant = grant();
    let scope = grant.scope;
    let clear = inventory(scope);
    let mut held = inventory(scope);
    // An inherited hold can change without rewriting the compliance record.
    held.compliance_record.hold = Active;
    let saved = manifest_sha256(&grant, &held).unwrap();
    let preview = |source, copy| {
        plan_migration_retention(
            scope.tenant_id,
            scope.recording,
            &migrations(source, copy),
            END + 2 * DAY,
        )
        .unwrap()
    };
    assert_eq!(verify(&grant, &held, &held, saved), Ok(()));
    for (source, copy) in [(held, held), (held, clear), (clear, held)] {
        let plan = preview(source, copy);
        assert_eq!(plan.compliance_record.artifact.hold, Active);
        assert_eq!(plan.compliance_record.action, Action::Hold);
        for sibling in [plan.recording, plan.transcript] {
            assert_eq!(sibling.artifact.hold, Clear);
            assert_eq!(sibling.action, Action::Retain);
        }
    }
    // Even a matching release needs fresh approval. The policy clocks keep running.
    for (source, copy) in [(held, clear), (clear, held), (clear, clear)] {
        assert_eq!(
            verify(&grant, &source, &copy, saved),
            Err(ManifestError::DigestMismatch)
        );
    }
    let renewed = manifest_sha256(&grant, &clear).unwrap();
    verify(&grant, &clear, &clear, renewed).unwrap();
    let released = preview(clear, clear);
    assert_eq!(released.recording.action, Action::Purge);
    assert_eq!(released.transcript.action, Action::Purge);
}

#[test]
fn matching_corruption_passes_pairwise_checks_but_fails_the_saved_commitment() {
    let grant = grant();
    let scope = grant.scope;
    let source = inventory(scope);
    let saved = manifest_sha256(&grant, &source).unwrap();
    let preview =
        |a, b| plan_migration_retention(scope.tenant_id, scope.recording, &migrations(a, b), END);
    for class in [Recording, Transcript, ComplianceRecord] {
        let mut changed = inventory(scope);
        let entry = match class {
            Recording => &mut changed.recording,
            Transcript => &mut changed.transcript,
            ComplianceRecord => &mut changed.compliance_record,
        };
        entry.sha256.0[31] ^= 1;
        assert_eq!(
            preview(source, changed).err(),
            Some(MigrationError::InvalidChecksum(class))
        );
        assert!(preview(changed, changed).is_ok());
        for original in [source, changed] {
            assert_eq!(
                verify(&grant, &original, &changed, saved),
                Err(ManifestError::DigestMismatch),
                "{class:?}"
            );
        }
    }
}

#[test]
fn incomplete_or_misbound_evidence_rejects_the_entire_preview() {
    let grant = grant();
    let scope = grant.scope;
    let source = inventory(scope);
    let saved = manifest_sha256(&grant, &source).unwrap();
    let failure = |artifacts: MigrationArtifacts<ArtifactMigration>| {
        plan_migration_retention(scope.tenant_id, scope.recording, &artifacts, END + 2 * DAY).err()
    };
    let mut partial = migrations(source, inventory(scope));
    partial.compliance_record.destination = None;
    assert_eq!(
        failure(partial),
        Some(MigrationError::MissingDestination(ComplianceRecord))
    );

    let mut unknown = inventory(scope);
    unknown.compliance_record.hold = Unknown;
    let mut missing_hash = inventory(scope);
    missing_hash.transcript.sha256 = Digest([0; 32]);
    let mut swapped = inventory(scope);
    std::mem::swap(&mut swapped.transcript, &mut swapped.compliance_record);
    let mut foreign = inventory(scope);
    foreign.recording.scope.tenant_id += 1;
    for (copy, migration_error, manifest_error) in [
        (
            unknown,
            MigrationError::Retention(ComplianceRecord, PlanError::UnknownHold),
            ManifestError::InvalidEntry,
        ),
        (
            missing_hash,
            MigrationError::InvalidChecksum(Transcript),
            ManifestError::InvalidEntry,
        ),
        (
            swapped,
            MigrationError::ClassMismatch(Transcript),
            ManifestError::InvalidEntry,
        ),
        (
            foreign,
            MigrationError::ScopeMismatch(Recording),
            ManifestError::Denied,
        ),
    ] {
        assert_eq!(failure(migrations(source, copy)), Some(migration_error));
        assert_eq!(verify(&grant, &source, &copy, saved), Err(manifest_error));
    }
}

fn participant(actor: ActorId, may_view: bool) -> Participant {
    Participant {
        actor,
        consent: Consent::Granted,
        may_view,
    }
}

fn speech(speaker: ActorId) -> SpeakerSegment {
    SpeakerSegment {
        speaker,
        start_us: 0,
        end_us: 1_000_000,
    }
}

#[test]
fn migration_regrant_does_not_restore_revoked_playback_or_segment_access() {
    let mut current = grant();
    let scope = current.scope;
    let source = inventory(scope);
    let copy = inventory(scope);
    let saved = manifest_sha256(&current, &source).unwrap();
    verify(&current, &source, &copy, saved).unwrap();

    let viewer = current.actor;
    let access = |may_view| {
        plan_transcript_retention(
            RecordingSnapshot {
                recording: copy.recording.scope.recording,
                ended_at_secs: END,
                duration_us: 1_000_000,
                hold: copy.recording.hold,
                participants: &[participant(viewer, may_view)],
                segments: &[speech(viewer)],
            },
            POLICY,
            END,
        )
        .unwrap()
    };
    let before = access(true);
    assert!(before.can_play_recording(scope.recording, viewer));
    assert!(before.can_read_segment(scope.recording, viewer, 0));

    current.access = MigrationAccess::Revoked;
    assert_eq!(
        manifest_sha256(&current, &source),
        Err(ManifestError::Denied)
    );
    assert_eq!(
        verify(&current, &source, &copy, saved),
        Err(ManifestError::Denied)
    );
    current.access = MigrationAccess::Granted(Generation(18));
    assert_eq!(
        verify(&current, &source, &copy, saved),
        Err(ManifestError::DigestMismatch)
    );
    let renewed = manifest_sha256(&current, &source).unwrap();
    verify(&current, &source, &copy, renewed).unwrap();
    let after = access(false);
    assert_eq!(after.summary(), before.summary());
    assert!(!after.can_play_recording(scope.recording, viewer));
    assert!(!after.can_read_segment(scope.recording, viewer, 0));
}

#[test]
fn identical_transcript_bytes_do_not_preserve_stale_citations_or_meeting_grants() {
    let grant = grant();
    let scope = grant.scope;
    let source = inventory(scope);
    let saved = manifest_sha256(&grant, &source).unwrap();
    let mut revised = inventory(scope);
    revised.transcript.version = VersionId::new(203).unwrap();
    assert_eq!(
        verify(&grant, &source, &revised, saved),
        Err(ManifestError::DigestMismatch)
    );
    let refreshed = manifest_sha256(&grant, &revised).unwrap();
    verify(&grant, &revised, &revised, refreshed).unwrap();

    let authority = AuthorityKey {
        actor: grant.actor,
        scope: ResourceScope::Meeting(MeetingId::new(23).unwrap()),
        generation: Generation(29),
    };
    let request = ExcerptRequest {
        tenant_id: scope.tenant_id,
        recording: scope.recording,
        version: revised.transcript.version,
        authority,
    };
    let roster = [participant(authority.actor, true)];
    let segments = [TranscriptSegment {
        speech: speech(authority.actor),
        text: LINE,
        pii_bytes: Some(&[]),
    }];
    let read = |citation, live| {
        plan_transcript_excerpts(citation, END, |_| {
            Some(ExcerptSnapshot {
                tenant_id: scope.tenant_id,
                authority: live,
                version: revised.transcript.version,
                transcript: TranscriptSnapshot {
                    recording: scope.recording,
                    ended_at_secs: END,
                    duration_us: 1_000_000,
                    hold: revised.transcript.hold,
                    participants: &roster,
                    segments: &segments,
                    origin_pts_us: 0,
                    consent_gaps_pts_us: &[],
                    pii_pts_us: &[],
                },
                retention: POLICY,
                time_review_complete: true,
                max_cues: 1,
            })
        })
    };
    let stale = ExcerptRequest {
        version: source.transcript.version,
        ..request
    };
    assert_eq!(
        read(stale, authority).err(),
        Some(ExcerptError::AccessDenied)
    );
    let visible = read(request, authority).unwrap();
    assert_eq!(visible.segments().len(), 1);
    assert!(visible.segments()[0].text.as_ref() == LINE);
    assert_eq!(
        plan_transcript_excerpts(request, END, |_| None).err(),
        Some(ExcerptError::AccessDenied)
    );
    let regranted = AuthorityKey {
        generation: Generation(30),
        ..authority
    };
    assert_eq!(
        read(request, regranted).err(),
        Some(ExcerptError::AccessDenied)
    );
    let fresh = ExcerptRequest {
        authority: regranted,
        ..request
    };
    assert_eq!(read(fresh, regranted).unwrap().segments().len(), 1);
}
