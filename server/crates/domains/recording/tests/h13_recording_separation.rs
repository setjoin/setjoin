#![forbid(unsafe_code)]

use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{ActorId, Generation, MeetingId, RecordingId},
    recording::RecordingState,
};
use setjoin_recording::{
    consent_withdrawal_plan::{plan_consent_withdrawal, Disposition, PlanError as WithdrawalError},
    hls_segment_manifest::{ManifestError, ManifestFence, Segment},
    retention_auto_purge_guard as purge,
    retention_gc_planner::ArchiveConsent,
    transcript_retention_plan::{
        plan_transcript_retention, Action, Consent, LegalHold, Participant, RecordingSnapshot,
        Retention::{Days, Indefinite},
        RetentionPolicy, SpeakerSegment,
    },
};

const END: i64 = 100;
const DAY: i64 = 86_400;

fn recording() -> RecordingId {
    RecordingId::new(71).unwrap()
}

fn actor(id: i64) -> ActorId {
    ActorId::new(id).unwrap()
}

fn roster() -> [Participant; 2] {
    [1, 2].map(|id| Participant {
        actor: actor(id),
        consent: Consent::Granted,
        may_view: true,
    })
}

fn speech() -> [SpeakerSegment; 2] {
    [
        SpeakerSegment {
            speaker: actor(1),
            start_us: 0,
            end_us: 500_000,
        },
        SpeakerSegment {
            speaker: actor(2),
            start_us: 750_000,
            end_us: 1_250_000,
        },
    ]
}

fn snapshot<'a>(
    participants: &'a [Participant],
    segments: &'a [SpeakerSegment],
    hold: LegalHold,
) -> RecordingSnapshot<'a> {
    RecordingSnapshot {
        recording: recording(),
        ended_at_secs: END,
        duration_us: 2_000_000,
        hold,
        participants,
        segments,
    }
}

#[test]
fn hold_release_applies_original_deadlines_independently() {
    for (recording_period, transcript, play, read) in [
        (Days(1), Indefinite, false, true),
        (Indefinite, Days(1), true, false),
    ] {
        let policy = RetentionPolicy {
            recording: recording_period,
            transcript,
        };
        let plan = |hold, now| {
            plan_transcript_retention(snapshot(&roster(), &speech(), hold), policy, now).unwrap()
        };
        let before = plan(LegalHold::Clear, END + DAY - 1);
        assert!(before.can_play_recording(recording(), actor(1)));
        assert!(before.can_read_segment(recording(), actor(1), 0));

        let held = plan(LegalHold::Active, END + DAY);
        assert_eq!(held.summary().recording, Action::Hold);
        assert_eq!(held.summary().transcript, Action::Hold);
        assert_eq!(held.summary().segments_on_hold, 2);
        assert!(!held.can_play_recording(recording(), actor(1)));
        assert!(!held.can_read_segment(recording(), actor(1), 0));

        let released = plan(LegalHold::Clear, END + DAY);
        assert_eq!(released.can_play_recording(recording(), actor(1)), play);
        assert_eq!(released.can_read_segment(recording(), actor(1), 0), read);
        assert_eq!(
            released.summary().segments_to_purge,
            if read { 0 } else { 2 }
        );
        assert_eq!(released.summary().segments_on_hold, 0);
    }
}

#[test]
fn withdrawal_receipt_distinguishes_quarantine_from_media_and_transcript_edits() {
    let mut participants = roster();
    participants[1].consent = Consent::Withdrawn;
    let media = [0, 1].map(|i| Segment {
        sequence: 40 + i,
        pts_us: i * 1_000_000,
        duration_us: 1_000_000,
        sha256: format!("{:064x}", i + 1),
    });
    let authority = AuthorityKey {
        actor: actor(2),
        scope: ResourceScope::Meeting(MeetingId::new(5).unwrap()),
        generation: Generation(3),
    };
    let withdrawal = |hold, current| {
        let fence = ManifestFence {
            recording: recording(),
            authority: current,
            hold,
        };
        plan_consent_withdrawal(
            snapshot(&participants, &speech(), hold),
            END,
            &media,
            authority,
            |id| (id == fence.recording).then_some(fence),
        )
    };
    let held = withdrawal(LegalHold::Active, authority).unwrap();
    let receipt = held.receipt();
    assert_eq!(receipt.disposition, Disposition::QuarantineRestrictedCopy);
    assert!(held.media_sequences_to_drop().is_empty());
    assert!(held.transcript_segments_to_drop().is_empty());

    // One withdrawn utterance overlaps both media fragments.
    let released = withdrawal(LegalHold::Clear, authority).unwrap();
    assert_eq!(released.media_sequences_to_drop(), &[40, 41]);
    assert_eq!(released.transcript_segments_to_drop(), &[1]);
    assert_eq!(released.receipt().media_segments_to_drop, 2);
    assert_eq!(released.receipt().transcript_segments_to_drop, 1);
    assert_ne!(released.receipt().sha256, receipt.sha256);
    assert!(!released.verify_receipt(&receipt));
    assert!(held.verify_receipt(&receipt));

    let advanced = AuthorityKey {
        generation: Generation(4),
        ..authority
    };
    assert_eq!(
        withdrawal(LegalHold::Clear, advanced).err(),
        Some(WithdrawalError::Media(ManifestError::Unauthorized))
    );
    let access = plan_transcript_retention(
        snapshot(&participants, &speech(), LegalHold::Clear),
        RetentionPolicy {
            recording: Indefinite,
            transcript: Indefinite,
        },
        END,
    )
    .unwrap();
    assert!(!access.can_play_recording(recording(), actor(1)));
    assert!(access.can_read_segment(recording(), actor(1), 0));
    assert!(!access.can_read_segment(recording(), actor(1), 1));
    assert!(!access.can_read_segment(recording(), actor(2), 0));
}

#[test]
fn purge_approvals_cannot_override_holds_or_grant_transcript_access() {
    let target = purge::PurgeTarget {
        tenant_id: 7,
        recording: recording(),
        generation: Generation(8),
    };
    let executor = purge::PurgeAuthority {
        tenant_id: 7,
        actor: actor(3),
        may_auto_purge: true,
    };
    let policy = purge::PurgePolicy {
        tenant_id: 7,
        retention_secs: DAY,
        grace_secs: 60,
        batch_cap: 1,
    };
    let signers = [actor(4), actor(5)];
    let votes = signers.map(|signer| purge::Approval {
        target,
        signer_tenant_id: 7,
        signer,
        origin: purge::Origin::DirectUser,
    });
    let row = purge::RecordingSnapshot {
        target,
        created_at_secs: 0,
        state: RecordingState::Ready,
        hold: LegalHold::Clear,
        consent: ArchiveConsent::Clear,
        retention_lock: purge::RetentionLock::Clear,
        pinned: true,
        executive: false,
        approvals: Some(votes),
    };
    let now = END + DAY;
    let plan = |row, grants: &[ActorId]| {
        purge::plan_auto_purge(executor, policy, now, &[row], |key, signer, permission| {
            key == target && permission == "compliance.write" && grants.contains(&signer)
        })
    };
    let pending = plan(
        purge::RecordingSnapshot {
            approvals: None,
            ..row
        },
        &signers,
    )
    .unwrap();
    assert_eq!(pending.summary().awaiting_approval, 1);
    assert!(pending.targets().is_empty());
    assert_eq!(
        plan(row, &signers[..1]).err(),
        Some(purge::PlanError::Unauthorized)
    );
    let held = plan(
        purge::RecordingSnapshot {
            hold: LegalHold::Active,
            ..row
        },
        &signers,
    )
    .unwrap();
    assert_eq!(held.summary().protected, 1);
    assert!(held.targets().is_empty());
    let approved = plan(row, &signers).unwrap();
    assert!(approved.targets() == [target]);

    let access = plan_transcript_retention(
        snapshot(&roster(), &speech(), LegalHold::Clear),
        RetentionPolicy {
            recording: Days(1),
            transcript: Indefinite,
        },
        now,
    )
    .unwrap();
    assert!(!access.can_play_recording(recording(), actor(1)));
    assert!(access.can_read_segment(recording(), actor(1), 0));
    for principal in [executor.actor, signers[0], signers[1]] {
        assert!(!access.can_read_segment(recording(), principal, 0));
    }
}
