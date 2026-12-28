//! Verify captured fragments against an independent upload and recheck access at playback.

use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::request_digest_v1,
    content::VerifiedContentReceipt,
    error::ContractError,
    ids::{ActorId, Digest, Generation, MeetingId, NodeId, RecordingId, SpaceId, VersionId},
    recording::{
        Publication, PublicationDecision, PublishRecording, RecordingFacts, RecordingState,
    },
};
use setjoin_recording::{
    dvr_seek_window::PlaybackSnapshot,
    hls_segment_acl_guard::{Denied, HlsSegmentAclGuard, SegmentSnapshot},
    hls_segment_manifest::{
        build_segment_manifest, ManifestError, ManifestFence, Segment, SegmentManifest,
    },
    playback_token_guard::{PlaybackBinding, PlaybackPolicy},
    transcript_retention_plan::{Consent, LegalHold, Participant},
    watermark_burn_policy::Scope,
};

const FIRST: &str = "seg-00000000000000000001.m4s";
const MIDDLE: &str = "seg-00000000000000000002.m4s";
const LAST: &str = "seg-00000000000000000003.m4s";

fn fence() -> ManifestFence {
    ManifestFence {
        recording: RecordingId::new(11).unwrap(),
        authority: AuthorityKey {
            actor: ActorId::new(12).unwrap(),
            scope: ResourceScope::Meeting(MeetingId::new(13).unwrap()),
            generation: Generation(4),
        },
        hold: LegalHold::Clear,
    }
}

fn authorize(id: RecordingId) -> Option<ManifestFence> {
    (id == fence().recording).then_some(fence())
}

fn capture() -> Result<SegmentManifest, ManifestError> {
    // Independently computed SHA-256 values for "abc", "def" and "ghi".
    let hashes = [
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "cb8379ac2098aa165029e3938a51da0bcecfc008fd6795f401178647f96c5b34",
        "50ae61e841fac4e8f9e40baf2ad36ec868922ea48368c18f9535e47db56dd7fb",
    ];
    let segments = [0, 1, 2].map(|i| Segment {
        sequence: i as u64 + 1,
        pts_us: i as u64 * 1_000_000,
        duration_us: 1_000_000,
        sha256: hashes[i].into(),
    });
    build_segment_manifest(fence().recording, fence().authority, &segments, authorize)
}

fn measure(bytes: &str) -> Digest {
    // These ASCII fixtures contain no characters escaped by the v1 digest helper.
    Digest::from_hex(&request_digest_v1(bytes)).unwrap()
}

fn stored(name: &str, middle: Option<&str>) -> Option<Digest> {
    match name {
        FIRST => Some(measure("abc")),
        MIDDLE => middle.map(measure),
        LAST => Some(measure("ghi")),
        _ => None,
    }
}

fn no_read<T>(_: T, _: &str) -> Option<Digest> {
    panic!("unexpected media read")
}

#[test]
fn incomplete_or_rewritten_inventory_fails_before_any_media_read() -> Result<(), ManifestError> {
    let manifest = capture()?;
    let entries = manifest.entries();
    for count in 0..entries.len() {
        assert_eq!(
            manifest.verify(&entries[..count], authorize, no_read),
            Err(ManifestError::CountMismatch)
        );
    }
    let mut observed = entries.to_vec();
    observed[2].segment.sha256 = request_digest_v1("ghj");
    assert_eq!(
        manifest.verify(&observed, authorize, no_read),
        Err(ManifestError::EntryMismatch { index: 2 })
    );
    Ok(())
}

#[test]
fn partial_upload_stops_early_and_retry_rechecks_all_fragments() -> Result<(), ManifestError> {
    let manifest = capture()?;
    let verify = |middle: Option<&str>, expected_reads: &[&str]| {
        let mut expected = expected_reads.iter().copied();
        let result = manifest.verify(manifest.entries(), authorize, |id, name| {
            assert_eq!(id, fence().recording);
            assert_eq!(expected.next(), Some(name));
            stored(name, middle)
        });
        assert_eq!(expected.next(), None);
        result
    };

    // Complete metadata can accompany a missing, truncated or substituted object.
    for middle in [None, Some("de"), Some("deg")] {
        assert_eq!(
            verify(middle, &[FIRST, MIDDLE]),
            Err(ManifestError::UnverifiedContent { index: 1 })
        );
    }
    verify(Some("def"), &[FIRST, MIDDLE, LAST])
}

#[test]
fn publication_requires_the_exact_manifest_digest_even_for_identical_media() {
    let owner = fence().authority.actor;
    let space = SpaceId::new(14).unwrap();
    let content = VerifiedContentReceipt {
        space,
        owner,
        manifest_digest: measure("capture inventory"),
        whole_sha256: measure("abcdefghi"),
        bytes: 9,
        verification_generation: Generation(5),
    };
    let publication = Publication {
        recording: fence().recording,
        node: NodeId::new(15).unwrap(),
        version: VersionId::new(16).unwrap(),
        content,
    };
    let facts = RecordingFacts {
        recording: publication.recording,
        meeting: MeetingId::new(13).unwrap(),
        owner,
        space,
        capture_generation: Generation(6),
        participant_generation: Generation(7),
        state: RecordingState::PendingIngest,
        accepted: None,
    };
    let request = PublishRecording {
        meeting: facts.meeting,
        publication,
        authority: AuthorityKey {
            actor: owner,
            scope: ResourceScope::Drive(space),
            generation: Generation(8),
        },
        capture_generation: facts.capture_generation,
        participant_generation: facts.participant_generation,
    };
    let changed = VerifiedContentReceipt {
        manifest_digest: measure("different inventory"),
        ..content
    };
    assert_eq!(
        request.plan(facts, request.authority, changed),
        Err(ContractError::UnverifiedContent)
    );
    assert_eq!(
        request.plan(facts, request.authority, content),
        Ok(PublicationDecision::AtomicPublish(publication))
    );
}

#[test]
fn revoked_access_blocks_verified_manifest_and_cached_playback() -> Result<(), Denied> {
    let manifest = capture().unwrap();
    let current = fence();
    manifest
        .verify(manifest.entries(), authorize, |id, name| {
            assert_eq!(id, current.recording);
            stored(name, Some("def"))
        })
        .unwrap();
    let scope = Scope {
        tenant_id: 1,
        recording: current.recording,
        viewer: current.authority.actor,
    };
    let policy = PlaybackPolicy {
        binding: PlaybackBinding {
            scope,
            revocation_epoch: 1,
            consent_epoch: 2,
            watermark_epoch: 3,
        },
        may_play: true,
        consent: Consent::Granted,
        revoked_through_secs: None,
    };
    let session = Generation(9);
    let snapshot = || SegmentSnapshot {
        policy,
        session_generation: session,
        playlist: &manifest,
        playback: PlaybackSnapshot {
            tenant_id: scope.tenant_id,
            fence: current,
            participant: Participant {
                actor: scope.viewer,
                consent: Consent::Granted,
                may_view: true,
            },
            window_us: 0..manifest.total_duration_us(),
            consent_gaps: &[],
        },
    };
    let mut guard = HlsSegmentAclGuard::issue(policy, current.authority, session, 100, 60)?;
    let admitted = guard.admit(
        MIDDLE,
        101,
        |_| Some(snapshot()),
        |requested, name| {
            assert!(requested == scope);
            stored(name, Some("def"))
        },
    )?;
    assert_eq!(admitted.sequence, 2);
    assert_eq!(admitted.sha256, measure("def"));

    let cached = guard.admit(MIDDLE, 102, |_| Some(snapshot()), no_read)?;
    assert!(cached == admitted);

    let mut renewed = current;
    renewed.authority.generation = Generation(5);
    for live in [None, Some(renewed)] {
        assert_eq!(
            manifest.verify(manifest.entries(), |_| live, no_read),
            Err(ManifestError::Unauthorized)
        );
    }

    assert!(guard.admit(MIDDLE, 103, |_| None, no_read).is_err());
    // Replaying the old snapshot cannot revive the session, even before expiry.
    for name in [MIDDLE, LAST] {
        assert!(guard
            .admit(name, 104, |_| Some(snapshot()), no_read)
            .is_err());
    }
    Ok(())
}
