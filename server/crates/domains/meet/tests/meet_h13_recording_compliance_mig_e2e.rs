//! Meet-side cutover checks for #1197. The recording domain verifies the split
//! manifest. Here each copy has its own replay history and delivery checks.

use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    content::VerifiedContentReceipt,
    envelope::{Classification, Envelope, Expected, Kind, Scope, SCHEMA_VERSION},
    error::ContractError,
    ids::{ActorId, Digest, Generation, MeetingId, NodeId, RecordingId, SpaceId, VersionId},
    recording::{
        Publication, PublicationDecision, PublishRecording, RecordingFacts, RecordingState,
    },
};
use setjoin_meet::{
    artifact_authz::{self as access, Action, Artifact, Denial, SessionState},
    live_caption_policy::{self as captions, Disposition, LegalHold, Retention},
    rtc_session_policy::{Identity, Role},
};
use sha2::{Digest as _, Sha256};

const ROUND: captions::Scope = captions::Scope {
    meeting_id: 23,
    room: 31,
    generation: 5,
};
const OWNER: i64 = 17;
const HOST: Identity = Identity::User(OWNER);

fn caption_policy(retention: Retention) -> captions::LiveCaptionPolicy {
    let grant = captions::MeetingGrant {
        scope: ROUND,
        feature_enabled: true,
        meeting_enabled: true,
        allow_translation: false,
        allow_transcript: true,
        allow_guest_viewing: false,
    };
    let options = captions::Options {
        translate: false,
        retention,
    };
    let host = captions::Participant {
        room: ROUND.room,
        identity: HOST,
        role: Role::Host,
    };
    let mut policy = captions::LiveCaptionPolicy::enable(grant, HOST, options, &[host]).unwrap();
    assert_eq!(
        policy.consent(ROUND, HOST, captions::Consent::Grant(options)),
        Ok(captions::State::Live)
    );
    policy
}

#[test]
fn recording_publication_rejects_equal_length_transcript_and_compliance_bytes() {
    let mut policy = caption_policy(Retention::Transcript { days: 30 });
    let line = policy
        .line(
            ROUND,
            HOST,
            captions::Kind::Final,
            "private speech",
            captions::Redaction::Mask,
            10,
        )
        .unwrap();
    let transcript = line.transcript(LegalHold::Active).unwrap().unwrap();
    assert_eq!(transcript.text, "[redacted]");
    assert_eq!(
        transcript.disposition,
        Disposition::PreserveUntilReleased { original_days: 30 }
    );

    let facts = RecordingFacts {
        recording: RecordingId::new(42).unwrap(),
        meeting: MeetingId::new(ROUND.meeting_id).unwrap(),
        owner: ActorId::new(OWNER).unwrap(),
        space: SpaceId::new(61).unwrap(),
        capture_generation: Generation(7),
        participant_generation: Generation(9),
        state: RecordingState::PendingIngest,
        accepted: None,
    };
    let authority = AuthorityKey {
        actor: facts.owner,
        scope: ResourceScope::Drive(facts.space),
        generation: Generation(11),
    };
    // Hold all other verifier facts constant to isolate the whole-file digest.
    let receipt = |bytes: &[u8]| VerifiedContentReceipt {
        space: facts.space,
        owner: facts.owner,
        manifest_digest: Digest([3; 32]),
        whole_sha256: Digest(Sha256::digest(bytes).into()),
        bytes: bytes.len() as u64,
        verification_generation: Generation(2),
    };
    let publication = Publication {
        recording: facts.recording,
        node: NodeId::new(62).unwrap(),
        version: VersionId::new(63).unwrap(),
        content: receipt(b"media-copy"),
    };
    let request = PublishRecording {
        meeting: facts.meeting,
        publication,
        authority,
        capture_generation: facts.capture_generation,
        participant_generation: facts.participant_generation,
    };
    assert_eq!(
        request.plan(facts, authority, receipt(b"media-copy")),
        Ok(PublicationDecision::AtomicPublish(publication))
    );
    let ready = RecordingFacts {
        state: RecordingState::Ready,
        accepted: Some(publication),
        ..facts
    };
    for bytes in [transcript.text.as_bytes(), b"hold=true\n"] {
        let other = receipt(bytes);
        assert_eq!(other.bytes, publication.content.bytes);
        for current in [facts, ready] {
            assert_eq!(
                request.plan(current, authority, other),
                Err(ContractError::UnverifiedContent)
            );
        }
    }
    assert_eq!(
        request.plan(ready, authority, receipt(b"media-copy")),
        Ok(PublicationDecision::AlreadyAccepted(publication))
    );
}

#[test]
fn each_copy_replays_only_its_own_version_under_current_authority() {
    let owner = ActorId::new(OWNER).unwrap();
    let scope = Scope {
        tenant_id: 13,
        owner,
        authority: AuthorityKey {
            actor: owner,
            scope: ResourceScope::Meeting(MeetingId::new(ROUND.meeting_id).unwrap()),
            generation: Generation(8),
        },
    };
    // Independent request fixtures for the same recording. A hold release
    // changes the compliance request even when both content versions survive.
    let copies: [(&str, &[u8], &[u8]); 3] = [
        (
            "42/media",
            b"copy recording 42 v63",
            b"copy recording 42 v64",
        ),
        (
            "42/text",
            b"copy transcript 42 v8",
            b"copy transcript 42 v9",
        ),
        (
            "42/holds",
            b"copy compliance 42 v3 active",
            b"copy compliance 42 v3 clear",
        ),
    ];
    let saved = copies.map(|(key, payload, _)| Envelope {
        schema_version: SCHEMA_VERSION,
        correlation_id: "cutover",
        scope,
        kind: Kind::Idempotency { key },
        payload,
    });
    for (index, (key, _, changed)) in copies.into_iter().enumerate() {
        let original = saved[index];
        assert_eq!(
            original.validate(scope, Expected::Vacant { key }),
            Ok(Classification::FirstUse)
        );
        let retry = Envelope {
            correlation_id: "retry",
            ..original
        };
        let recorded = Expected::Recorded(&original);
        assert_eq!(retry.validate(scope, recorded), Ok(Classification::Replay));
        let drift = Envelope {
            payload: changed,
            ..retry
        };
        assert_eq!(
            drift.validate(scope, recorded),
            Ok(Classification::Conflict)
        );
        for (other_index, other) in saved.iter().enumerate() {
            if other_index != index {
                assert_eq!(
                    retry.validate(scope, Expected::Recorded(other)),
                    Err(ContractError::InvalidState)
                );
                let swapped = Envelope {
                    payload: other.payload,
                    ..retry
                };
                assert_eq!(
                    swapped.validate(scope, recorded),
                    Ok(Classification::Conflict)
                );
            }
        }
        let mut renewed = scope;
        renewed.authority.generation = Generation(9);
        let fresh = Envelope {
            scope: renewed,
            ..retry
        };
        assert_eq!(
            fresh.validate(renewed, recorded),
            Err(ContractError::StaleAuthority)
        );
    }
}

#[test]
fn hold_release_restores_the_original_term_without_creating_extra_transcripts() {
    for retention in [Retention::Ephemeral, Retention::Transcript { days: 30 }] {
        let mut policy = caption_policy(retention);
        let partial = policy
            .line(
                ROUND,
                HOST,
                captions::Kind::Partial,
                "draft",
                captions::Redaction::Cleared,
                1,
            )
            .unwrap();
        assert!(partial.transcript(LegalHold::Active).unwrap().is_none());
        let line = policy
            .line(
                ROUND,
                HOST,
                captions::Kind::Final,
                "approved",
                captions::Redaction::Cleared,
                2,
            )
            .unwrap();
        if retention == Retention::Ephemeral {
            assert!(line.transcript(LegalHold::Active).unwrap().is_none());
            continue;
        }
        assert_eq!(
            line.transcript(LegalHold::Unknown).err(),
            Some(captions::Refusal::UnknownHold)
        );
        let held = line.transcript(LegalHold::Active).unwrap().unwrap();
        assert_eq!(held.text, "approved");
        assert_eq!(
            held.disposition,
            Disposition::PreserveUntilReleased { original_days: 30 }
        );
        let released = line.transcript(LegalHold::Clear).unwrap().unwrap();
        assert_eq!(released.text, held.text);
        assert_eq!(released.disposition, Disposition::ExpireAfter { days: 30 });
    }
}

#[test]
fn copied_media_and_transcript_require_independent_current_grants() {
    let scope = access::Scope {
        tenant_id: 13,
        meeting_id: ROUND.meeting_id,
        principal_id: OWNER,
    };
    let mut session = access::Session {
        scope,
        role: access::Role::Organizer,
        state: SessionState::Active,
        tenant_recording_consent: true,
        live_participant: false,
    };
    let mut grant = access::Grant {
        scope,
        permissions: access::Permissions {
            recording_download: true,
            transcript_view: true,
            ..Default::default()
        },
    };
    let media = |s: &access::Session, g: &access::Grant| {
        s.authorize(g, Artifact::Recording, Action::Download)
    };
    let text = |s: &access::Session, g: &access::Grant| {
        s.authorize(g, Artifact::Transcript, Action::Export)
    };
    assert_eq!(media(&session, &grant), Ok(()));
    assert_eq!(text(&session, &grant), Err(Denial::Forbidden));
    grant.permissions.transcript_export = true;
    session.tenant_recording_consent = false;
    assert_eq!(media(&session, &grant), Err(Denial::ConsentRequired));
    assert_eq!(text(&session, &grant), Ok(()));

    session.tenant_recording_consent = true;
    session.state = SessionState::OnHold;
    assert_eq!(media(&session, &grant), Err(Denial::InactiveSession));
    assert_eq!(text(&session, &grant), Err(Denial::InactiveSession));
    // A permission withdrawn during the hold stays withdrawn on release.
    grant.permissions.recording_download = false;
    session.state = SessionState::Active;
    assert_eq!(media(&session, &grant), Err(Denial::Forbidden));
    assert_eq!(text(&session, &grant), Ok(()));

    grant.permissions.recording_download = true;
    grant.scope.tenant_id += 1;
    assert_eq!(media(&session, &grant), Err(Denial::InvalidScope));
    assert_eq!(text(&session, &grant), Err(Denial::InvalidScope));
}
