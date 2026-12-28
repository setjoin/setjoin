#![forbid(unsafe_code)]

use super::Operation::*;
use super::*;

const OPS: [Operation; 7] = [
    Playback,
    TranscriptRead,
    RecapSummary(Sources::Recording),
    RecapSummary(Sources::Transcript),
    RecapSummary(Sources::Both),
    RecordingDownload,
    TranscriptExport,
];

fn scope() -> Scope {
    Scope {
        tenant_id: 11,
        meeting: MeetingId::new(22).unwrap(),
        recording: RecordingId::new(33).unwrap(),
        owner: ActorId::new(44).unwrap(),
        viewer: ActorId::new(55).unwrap(),
        capture_generation: Generation(66),
        participant_generation: Generation(77),
        grant_generation: Generation(88),
    }
}

fn access() -> LiveAccess {
    let retained = |end| Retention {
        consent: Consent::Granted,
        retain_until_secs: Some(end),
    };
    LiveAccess {
        scope: scope(),
        state: RecordingState::Ready,
        participant: Participant::Host,
        hold: LegalHold::Clear,
        artifact: None,
        grant: Grant {
            scope: scope(),
            valid_from_secs: 10,
            expires_at_secs: 50,
            playback: true,
            transcript_read: true,
            recap_summary: true,
            recording_download: true,
            transcript_export: true,
        },
        recording: retained(20),
        transcript: retained(30),
        recap: Some(Recap {
            retention: retained(40),
            processing_approved: true,
        }),
        download_dlp: DownloadDlp::Allow,
    }
}

fn artifact(scope: Scope, operation: Operation) -> Artifact {
    Artifact {
        scope,
        operation,
        source_sha256: Digest([0xaa; 32]),
        nonce: [0xbb; 16],
    }
}

fn inventory(live: LiveAccess, op: Operation) -> LiveAccess {
    LiveAccess {
        artifact: Some(artifact(scope(), op)),
        ..live
    }
}

fn delivery(scope: Scope, operation: Operation) -> Delivery {
    let rendition_sha256 = Digest([0xcc; 32]);
    Delivery {
        rendition_sha256,
        observed: artifact(scope, operation)
            .digests(rendition_sha256)
            .unwrap(),
    }
}

fn guard() -> RecapAccessGuard {
    RecapAccessGuard::new(scope()).unwrap()
}

fn check(
    session: &mut RecapAccessGuard,
    live: LiveAccess,
    op: Operation,
    now: i64,
) -> Result<i64, Denied> {
    session
        .admit(
            scope(),
            op,
            now,
            |s, requested| {
                assert_eq!((s, requested), (scope(), op));
                Some(inventory(live, op))
            },
            |s, requested| {
                assert_eq!((s, requested), (scope(), op));
                Some(delivery(s, requested))
            },
        )
        .map(|admission| {
            assert_eq!(admission.rendition_sha256, Digest([0xcc; 32]));
            admission.expires_at_secs
        })
}

#[test]
fn every_grant_combination_checks_the_operation_and_its_sources() {
    for mask in 0..32 {
        for participant in [
            Participant::Host,
            Participant::Organizer,
            Participant::Attendee,
        ] {
            let mut live = access();
            live.participant = participant;
            live.grant.playback = mask & 1 != 0;
            live.grant.transcript_read = mask & 2 != 0;
            live.grant.recap_summary = mask & 4 != 0;
            live.grant.recording_download = mask & 8 != 0;
            live.grant.transcript_export = mask & 16 != 0;
            let mut session = guard();
            for (op, required) in OPS.into_iter().zip([1, 2, 5, 6, 7, 9, 18]) {
                let may_transfer = participant != Participant::Attendee || required < 8;
                assert_eq!(
                    check(&mut session, live, op, 10).is_ok(),
                    mask & required == required && may_transfer,
                    "{op:?} {mask:05b} {participant:?}"
                );
            }
        }
    }
}

fn deny_before_delivery(live: LiveAccess, op: Operation, now: i64) {
    let result = guard().admit(
        scope(),
        op,
        now,
        |_, _| Some(inventory(live, op)),
        |_, _| unreachable!(),
    );
    assert_eq!(result.err(), Some(Denied));
}

#[test]
fn hold_precedes_all_grants_and_release_never_restarts_retention() {
    for (op, end) in OPS.into_iter().zip([20, 30, 20, 30, 20, 20, 30]) {
        let mut session = guard();
        let mut live = access();
        assert_eq!(check(&mut session, live, op, end - 1), Ok(end));
        for hold in [LegalHold::Active, LegalHold::Unknown] {
            live.hold = hold;
            deny_before_delivery(live, op, end - 1);
            assert_eq!(check(&mut session, live, op, end - 1), Err(Denied));
        }
        live.hold = LegalHold::Clear;
        assert_eq!(check(&mut session, live, op, end), Err(Denied));
        assert_eq!(check(&mut session, live, op, end - 1), Err(Denied));
    }
}

#[test]
fn rereads_follow_shorter_live_deadlines_and_each_source_independently() {
    let mut session = guard();
    let mut live = access();
    let summary = RecapSummary(Sources::Both);
    assert_eq!(check(&mut session, live, summary, 10), Ok(20));
    live.recap.as_mut().unwrap().retention.retain_until_secs = Some(12);
    assert_eq!(check(&mut session, live, summary, 11), Ok(12));
    assert_eq!(check(&mut session, live, summary, 12), Err(Denied));
    live.transcript.retain_until_secs = Some(12);
    assert_eq!(check(&mut session, live, TranscriptRead, 12), Err(Denied));
    assert_eq!(check(&mut session, live, Playback, 12), Ok(20));
    live.grant.expires_at_secs = 13;
    assert_eq!(check(&mut session, live, RecordingDownload, 12), Ok(13));
    assert_eq!(
        check(&mut session, live, RecordingDownload, 13),
        Err(Denied)
    );
    assert_eq!(check(&mut session, access(), Playback, 13), Err(Denied));
}

#[test]
fn missing_or_withdrawn_consent_and_unknown_retention_block_dependent_artifacts() {
    for bad in [
        Retention {
            consent: Consent::Withdrawn,
            ..access().recording
        },
        Retention {
            consent: Consent::Unknown,
            ..access().recording
        },
        Retention {
            retain_until_secs: None,
            ..access().recording
        },
        Retention {
            retain_until_secs: Some(-1),
            ..access().recording
        },
    ] {
        let mut live = access();
        live.recording = bad;
        for op in [
            Playback,
            RecordingDownload,
            RecapSummary(Sources::Recording),
            RecapSummary(Sources::Both),
        ] {
            deny_before_delivery(live, op, 10);
        }
        assert_eq!(
            check(&mut guard(), live, RecapSummary(Sources::Transcript), 10),
            Ok(30)
        );
        live = access();
        live.transcript = bad;
        for op in [
            TranscriptRead,
            TranscriptExport,
            RecapSummary(Sources::Transcript),
            RecapSummary(Sources::Both),
        ] {
            deny_before_delivery(live, op, 10);
        }
        assert_eq!(
            check(&mut guard(), live, RecapSummary(Sources::Recording), 10),
            Ok(20)
        );
        live = access();
        live.recap.as_mut().unwrap().retention = bad;
        deny_before_delivery(live, RecapSummary(Sources::Both), 10);
    }
}

#[test]
fn missing_processing_approval_and_dlp_block_only_the_relevant_operations() {
    let mut live = access();
    live.recap.as_mut().unwrap().processing_approved = false;
    deny_before_delivery(live, RecapSummary(Sources::Recording), 10);
    live.recap = None;
    deny_before_delivery(live, RecapSummary(Sources::Transcript), 10);
    for dlp in [DownloadDlp::Unknown, DownloadDlp::Block] {
        live.download_dlp = dlp;
        deny_before_delivery(live, RecordingDownload, 10);
        deny_before_delivery(live, TranscriptExport, 10);
        assert_eq!(check(&mut guard(), live, Playback, 10), Ok(20));
        assert_eq!(check(&mut guard(), live, TranscriptRead, 10), Ok(30));
    }
}

#[test]
fn no_implicit_owner_grant_and_only_ready_content() {
    let owner = Scope {
        viewer: scope().owner,
        ..scope()
    };
    let mut live = access();
    live.scope = owner;
    live.grant.scope = owner;
    live.artifact = Some(artifact(owner, Playback));
    live.grant.playback = false;
    let mut session = RecapAccessGuard::new(owner).unwrap();
    assert!(session
        .admit(
            owner,
            Playback,
            10,
            |_, _| Some(live),
            |_, _| unreachable!()
        )
        .is_err());
    for state in [
        RecordingState::Requested,
        RecordingState::Active,
        RecordingState::Stopping,
        RecordingState::PendingIngest,
        RecordingState::Failed,
    ] {
        for op in OPS {
            deny_before_delivery(LiveAccess { state, ..access() }, op, 10);
        }
    }
}

#[test]
fn grant_windows_are_half_open_and_clock_rollback_cannot_reopen_access() {
    for (start, end, now) in [
        (-1, 50, 10),
        (10, 10, 10),
        (10, 9, 10),
        (10, 50, 9),
        (10, 50, 50),
        (0, 50, -1),
    ] {
        let mut live = access();
        live.grant.valid_from_secs = start;
        live.grant.expires_at_secs = end;
        deny_before_delivery(live, Playback, now);
    }
    let mut live = access();
    live.grant.valid_from_secs = 0;
    live.grant.expires_at_secs = i64::MAX;
    live.recording.retain_until_secs = Some(i64::MAX);
    let mut session = guard();
    assert_eq!(check(&mut session, live, Playback, 0), Ok(i64::MAX));
    assert_eq!(
        check(&mut session, live, Playback, i64::MAX - 1),
        Ok(i64::MAX)
    );
    assert_eq!(check(&mut session, live, Playback, 0), Err(Denied));
    deny_before_delivery(live, Playback, i64::MAX);
}

fn assert_evicted(session: &mut RecapAccessGuard) {
    assert!(session.is_evicted());
    for op in OPS {
        assert!(session
            .admit(
                scope(),
                op,
                12,
                |_, _| unreachable!(),
                |_, _| unreachable!()
            )
            .is_err());
    }
}

#[test]
fn missing_or_revoked_participant_evicts_even_during_hold_and_before_evidence_lookup() {
    for participant in [
        Participant::Revoked,
        Participant::Deleted,
        Participant::Guest,
        Participant::External,
    ] {
        let mut session = guard();
        assert_eq!(check(&mut session, access(), Playback, 10), Ok(20));
        let live = LiveAccess {
            participant,
            hold: LegalHold::Active,
            ..access()
        };
        assert!(session
            .admit(
                scope(),
                TranscriptRead,
                11,
                |_, _| Some(inventory(live, TranscriptRead)),
                |_, _| unreachable!()
            )
            .is_err());
        assert_evicted(&mut session);
    }
    let mut session = guard();
    assert!(session
        .admit(scope(), Playback, 10, |_, _| None, |_, _| unreachable!())
        .is_err());
    assert_evicted(&mut session);
    let mut session = guard();
    assert_eq!(session.revoke(scope()), Ok(()));
    assert_evicted(&mut session);
}

#[test]
fn identity_and_generation_bounds_apply_before_any_lookup_or_embedding() {
    for id in [i64::MIN, -1, 0] {
        assert!(ActorId::new(id).is_err());
        assert!(MeetingId::new(id).is_err());
        assert!(RecordingId::new(id).is_err());
        assert!(RecapAccessGuard::new(Scope {
            tenant_id: id,
            ..scope()
        })
        .is_err());
    }
    let mut artifact = artifact(scope(), Playback);
    for g in [
        Generation(0),
        Generation(i64::MAX as u64 + 1),
        Generation(u64::MAX),
    ] {
        for invalid in [
            Scope {
                capture_generation: g,
                ..scope()
            },
            Scope {
                participant_generation: g,
                ..scope()
            },
            Scope {
                grant_generation: g,
                ..scope()
            },
        ] {
            assert!(RecapAccessGuard::new(invalid).is_err());
            artifact.scope = invalid;
            assert_eq!(artifact.watermark(), Err(Denied));
        }
    }
    let max = Generation(i64::MAX as u64);
    artifact.scope = Scope {
        tenant_id: i64::MAX,
        capture_generation: max,
        participant_generation: max,
        grant_generation: max,
        ..scope()
    };
    assert!(RecapAccessGuard::new(artifact.scope).is_ok());
    assert!(artifact.watermark().is_ok());
}

fn verify(op: Operation, evidence: Option<Delivery>) -> Result<Admission, Denied> {
    guard().admit(
        scope(),
        op,
        10,
        |_, _| Some(inventory(access(), op)),
        |_, _| evidence,
    )
}

#[test]
fn scope_must_match_session_live_facts_grant_and_both_commitments() {
    let original = delivery(scope(), Playback);
    for other in [
        Scope {
            tenant_id: 99,
            ..scope()
        },
        Scope {
            meeting: MeetingId::new(99).unwrap(),
            ..scope()
        },
        Scope {
            recording: RecordingId::new(99).unwrap(),
            ..scope()
        },
        Scope {
            owner: ActorId::new(99).unwrap(),
            ..scope()
        },
        Scope {
            viewer: ActorId::new(99).unwrap(),
            ..scope()
        },
        Scope {
            capture_generation: Generation(99),
            ..scope()
        },
        Scope {
            participant_generation: Generation(99),
            ..scope()
        },
        Scope {
            grant_generation: Generation(99),
            ..scope()
        },
    ] {
        let mut session = guard();
        assert_eq!(session.revoke(other), Err(Denied));
        assert!(session
            .admit(
                other,
                Playback,
                10,
                |_, _| unreachable!(),
                |_, _| unreachable!()
            )
            .is_err());
        assert_eq!(check(&mut session, access(), Playback, 10), Ok(20));
        let mut live = access();
        live.scope = other;
        assert_eq!(check(&mut session, live, Playback, 11), Err(Denied));
        assert_evicted(&mut session);
        live = access();
        live.grant.scope = other;
        deny_before_delivery(live, Playback, 10);
        let foreign = delivery(other, Playback);
        assert_ne!(foreign.observed.watermark, original.observed.watermark);
        assert_ne!(foreign.observed.manifest, original.observed.manifest);
        assert!(verify(Playback, Some(foreign)).is_err());
        let live = LiveAccess {
            artifact: Some(artifact(other, Playback)),
            ..access()
        };
        assert!(guard()
            .admit(
                scope(),
                Playback,
                10,
                |_, _| Some(live),
                |_, _| unreachable!()
            )
            .is_err());
    }
}

#[test]
fn operation_or_citation_substitution_never_reuses_evidence() {
    for op in OPS {
        let current = delivery(scope(), op);
        for other in OPS.into_iter().filter(|&other| other != op) {
            let wrong = delivery(scope(), other);
            assert_ne!(current.observed.watermark, wrong.observed.watermark);
            assert_ne!(current.observed.manifest, wrong.observed.manifest);
            assert!(verify(op, Some(wrong)).is_err());
        }
    }
}

#[test]
fn absent_zero_and_tampered_evidence_fails_closed() {
    assert!(verify(Playback, None).is_err());
    let original = delivery(scope(), Playback);
    for byte in [0, 1] {
        let changed = Digest([byte; 32]);
        let mut bad = original;
        bad.observed.watermark = changed;
        assert!(verify(Playback, Some(bad)).is_err());
        bad = original;
        bad.observed.manifest = changed;
        assert!(verify(Playback, Some(bad)).is_err());
        bad = original;
        bad.rendition_sha256 = changed;
        assert!(verify(Playback, Some(bad)).is_err());
    }
}

#[test]
fn missing_or_rotated_inventory_rejects_previously_valid_evidence() {
    let mut session = guard();
    assert_eq!(check(&mut session, access(), Playback, 10), Ok(20));
    let old = artifact(scope(), Playback);
    for current in [
        None,
        Some(artifact(scope(), RecordingDownload)),
        Some(Artifact {
            source_sha256: Digest([0; 32]),
            ..old
        }),
        Some(Artifact {
            source_sha256: Digest([1; 32]),
            ..old
        }),
        Some(Artifact {
            nonce: [0; 16],
            ..old
        }),
        Some(Artifact {
            nonce: [1; 16],
            ..old
        }),
    ] {
        let live = LiveAccess {
            artifact: current,
            ..access()
        };
        assert!(session
            .admit(
                scope(),
                Playback,
                11,
                |_, _| Some(live),
                |_, _| Some(delivery(scope(), Playback))
            )
            .is_err());
        assert!(!session.is_evicted());
    }
}

#[test]
fn stable_issuer_vectors_and_redacted_diagnostics() {
    let evidence = delivery(scope(), Playback);
    let hex = |s| Digest::from_hex(s).unwrap();
    assert_eq!(
        evidence.observed.watermark,
        hex("c27423e1882de6ffe2da3a194374dc2783612db03c9c956597ac1b2e7e557a91")
    );
    assert_eq!(
        evidence.observed.manifest,
        hex("fb4447eaf09a56dc237222cbcf57c741c69cae5370ba0914b7d2710dadaae860")
    );
    let admission = verify(Playback, Some(evidence)).unwrap();
    assert_eq!(format!("{:?}", scope()), "Scope([redacted])");
    assert_eq!(format!("{:?}", evidence.observed), "Digests([redacted])");
    assert_eq!(format!("{admission:?}"), "Admission([redacted])");
    assert_eq!(format!("{:?}", guard()), "RecapAccessGuard([redacted])");
}
