//! Logical purge and segment GC preview the same archive. Neither deletes bytes.

use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::request_digest_v1,
    ids::{ActorId, Digest, Generation, MeetingId, RecordingId},
    recording::RecordingState,
};
use setjoin_recording::{
    hls_segment_manifest::{
        build_segment_manifest, ManifestEntry, ManifestError, ManifestFence, Segment,
    },
    retention_auto_purge_guard as purge,
    retention_gc_planner::{self as gc, ArchiveConsent, OtherReferences},
    transcript_retention_plan::{LegalHold, Retention},
};

const POLICY: purge::PurgePolicy = purge::PurgePolicy {
    tenant_id: 7,
    retention_secs: 86_400,
    grace_secs: 60,
    batch_cap: 1,
};
const CREATED: i64 = 1_000;
const END: i64 = CREATED + 2;
const PURGE_AT: i64 = CREATED + POLICY.retention_secs + POLICY.grace_secs;
const SWEEP_AT: i64 = END + POLICY.retention_secs + POLICY.grace_secs;

// Independent SHA-256 fixtures for the stored fragments "abc" and "def".
const A: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const B: &str = "cb8379ac2098aa165029e3938a51da0bcecfc008fd6795f401178647f96c5b34";

fn executor() -> purge::PurgeAuthority {
    purge::PurgeAuthority {
        tenant_id: POLICY.tenant_id,
        actor: ActorId::new(11).unwrap(),
        may_auto_purge: true,
    }
}

fn recording(id: i64) -> purge::RecordingSnapshot {
    purge::RecordingSnapshot {
        target: purge::PurgeTarget {
            tenant_id: POLICY.tenant_id,
            recording: RecordingId::new(id).unwrap(),
            generation: Generation(3),
        },
        created_at_secs: CREATED,
        state: RecordingState::Ready,
        hold: LegalHold::Clear,
        consent: ArchiveConsent::Clear,
        retention_lock: purge::RetentionLock::Clear,
        pinned: false,
        executive: false,
        approvals: None,
    }
}

fn votes(target: purge::PurgeTarget) -> [purge::Approval; 2] {
    [21, 22].map(|id| purge::Approval {
        target,
        signer_tenant_id: POLICY.tenant_id,
        signer: ActorId::new(id).unwrap(),
        origin: purge::Origin::DirectUser,
    })
}

fn segment(sequence: u64, sha256: &str) -> Segment {
    Segment {
        sequence,
        pts_us: sequence * 1_000_000,
        duration_us: 1_000_000,
        sha256: sha256.into(),
    }
}

fn inventory<'a>(
    row: purge::RecordingSnapshot,
    renditions: &'a [&'a [Segment]],
) -> gc::RecordingSnapshot<'a> {
    gc::RecordingSnapshot {
        tenant_id: row.target.tenant_id,
        fence: ManifestFence {
            recording: row.target.recording,
            authority: AuthorityKey {
                actor: executor().actor,
                scope: ResourceScope::Meeting(MeetingId::new(31).unwrap()),
                generation: Generation(5),
            },
            hold: row.hold,
        },
        state: row.state,
        ended_at_secs: Some(END),
        retention: Retention::Days(1),
        consent: row.consent,
        renditions,
    }
}

fn candidates(
    records: &[gc::RecordingSnapshot<'_>],
    now: i64,
    mut references: impl FnMut(Digest) -> OtherReferences,
) -> Result<Vec<Digest>, gc::PlanError> {
    let scopes: Vec<_> = records
        .iter()
        .map(|row| gc::RecordingScope {
            recording: row.fence.recording,
            authority: row.fence.authority,
        })
        .collect();
    let plan = gc::plan_retention_gc(
        POLICY.tenant_id,
        &scopes,
        now,
        POLICY.grace_secs,
        POLICY.batch_cap,
        |tenant, id| {
            records
                .iter()
                .find(|row| row.tenant_id == tenant && row.fence.recording == id)
                .copied()
        },
        |tenant, digest| {
            assert_eq!(tenant, POLICY.tenant_id);
            references(digest)
        },
    )?;
    let mut digests = Vec::new();
    for batch in plan.batches() {
        assert_eq!(batch.tenant_id, POLICY.tenant_id);
        assert_eq!(batch.sha256.len(), 1);
        digests.extend_from_slice(batch.sha256);
    }
    Ok(digests)
}

#[test]
fn hold_overrides_both_votes_and_protects_shared_bytes_without_using_a_slot() {
    let mut held = recording(1);
    held.hold = LegalHold::Active;
    held.pinned = true;
    held.approvals = Some(votes(held.target));
    let expired = recording(2);
    let plan = purge::plan_auto_purge(
        executor(),
        POLICY,
        SWEEP_AT,
        &[held, expired],
        |target, signer, permission| {
            target == held.target
                && matches!(signer.get(), 21 | 22)
                && permission == "compliance.write"
        },
    )
    .unwrap();
    assert!(plan.targets() == [expired.target]);
    assert_eq!(
        plan.summary(),
        purge::AuditSummary {
            protected: 1,
            scheduled: 1,
            ..Default::default()
        }
    );

    // Scanning only the scheduled target would incorrectly expose B for collection.
    let shared: &[&[Segment]] = &[&[segment(0, B), segment(1, B)]];
    let mixed: &[&[Segment]] = &[&[segment(0, B), segment(1, A)]];
    let protected = inventory(held, shared);
    let eligible = inventory(expired, mixed);
    let unique = Digest::from_hex(A).unwrap();
    for rows in [[protected, eligible], [eligible, protected]] {
        let result = candidates(&rows, SWEEP_AT, |digest| {
            assert_eq!(digest, unique);
            OtherReferences::Clear
        });
        assert_eq!(result, Ok(vec![unique]));
    }
}

#[test]
fn release_invalidates_old_votes_and_requires_a_fresh_manifest() {
    let mut row = recording(1);
    row.executive = true;
    row.hold = LegalHold::Active;
    row.approvals = Some(votes(row.target));
    let media = [segment(0, A), segment(1, B)];
    let renditions: &[&[Segment]] = &[&media];
    let held = inventory(row, renditions);
    let build = |fence: ManifestFence| {
        build_segment_manifest(fence.recording, fence.authority, &media, |id| {
            (id == fence.recording).then_some(fence)
        })
        .unwrap()
    };
    let manifest = build(held.fence);
    assert!(manifest.legal_hold_pinned());
    assert_eq!(
        candidates(&[held], SWEEP_AT, |_| unreachable!()),
        Ok(vec![])
    );

    row.hold = LegalHold::Clear;
    row.target.generation = Generation(4);
    let released = inventory(row, renditions);
    assert_eq!(
        manifest.verify(
            manifest.entries(),
            |_| Some(released.fence),
            |_, _| unreachable!()
        ),
        Err(ManifestError::HoldChanged)
    );
    let fresh = build(released.fence);
    assert!(!fresh.legal_hold_pinned());
    assert_eq!(fresh.entries(), manifest.entries());

    let preflight = |snapshot| {
        purge::plan_auto_purge(
            executor(),
            POLICY,
            SWEEP_AT,
            &[snapshot],
            |_, _, _| unreachable!(),
        )
    };
    assert_eq!(preflight(row).err(), Some(purge::PlanError::Unauthorized));
    row.approvals = None;
    let pending = preflight(row).unwrap();
    assert!(pending.targets().is_empty());
    assert_eq!(pending.summary().awaiting_approval, 1);
    row.approvals = Some(votes(row.target));
    let preview = |live: &[i64]| {
        purge::plan_auto_purge(
            executor(),
            POLICY,
            SWEEP_AT,
            &[row],
            |target, signer, permission| {
                target == row.target
                    && live.contains(&signer.get())
                    && permission == "compliance.write"
            },
        )
    };
    for single in [[21], [22]] {
        assert_eq!(preview(&single).err(), Some(purge::PlanError::Unauthorized));
    }
    assert!(preview(&[21, 22]).unwrap().targets() == [row.target]);
    assert_eq!(
        candidates(&[released], SWEEP_AT, |_| OtherReferences::Clear),
        Ok(vec![
            Digest::from_hex(A).unwrap(),
            Digest::from_hex(B).unwrap()
        ])
    );
}

#[test]
fn logical_expiry_does_not_shorten_capture_grace_or_override_external_pins() {
    let row = recording(1);
    let preview = |now| {
        purge::plan_auto_purge(executor(), POLICY, now, &[row], |_, _, _| unreachable!()).unwrap()
    };
    assert_eq!(preview(PURGE_AT - 1).summary().in_grace, 1);
    assert!(preview(PURGE_AT).targets() == [row.target]);

    let media = [segment(0, B), segment(1, A)];
    let renditions: &[&[Segment]] = &[&media, &[segment(0, A), segment(1, A)]];
    let records = [inventory(row, renditions)];
    for now in [PURGE_AT, SWEEP_AT - 1] {
        assert_eq!(candidates(&records, now, |_| unreachable!()), Ok(vec![]));
    }
    let a = Digest::from_hex(A).unwrap();
    let b = Digest::from_hex(B).unwrap();
    let sweep = |status| {
        candidates(&records, SWEEP_AT, |digest| {
            if digest == b {
                status
            } else {
                OtherReferences::Clear
            }
        })
    };
    assert_eq!(sweep(OtherReferences::Protected), Ok(vec![a]));
    assert_eq!(
        sweep(OtherReferences::Unknown),
        Err(gc::PlanError::UnknownReferences)
    );
    assert_eq!(sweep(OtherReferences::Clear), Ok(vec![a, b]));
}

#[test]
fn incomplete_protection_or_corrupt_held_tail_invalidates_the_scan() {
    let first = recording(1);
    let mut tail = recording(2);
    tail.hold = LegalHold::Unknown;
    let plan = purge::plan_auto_purge(
        executor(),
        POLICY,
        SWEEP_AT,
        &[first, tail],
        |_, _, _| unreachable!(),
    );
    assert_eq!(plan.err(), Some(purge::PlanError::UnknownProtection));

    let media: &[&[Segment]] = &[&[segment(0, A)]];
    let scan = |last: gc::RecordingSnapshot<'_>| {
        candidates(
            &[inventory(first, media), last],
            SWEEP_AT,
            |_| unreachable!(),
        )
    };
    assert_eq!(
        scan(inventory(tail, media)),
        Err(gc::PlanError::UnknownHold)
    );
    tail.hold = LegalHold::Active;
    for bad in ["0".repeat(64), B.to_uppercase(), B[..63].to_owned()] {
        let broken = [segment(0, A), segment(1, &bad)];
        assert_eq!(
            scan(inventory(tail, &[&broken])),
            Err(gc::PlanError::Manifest(ManifestError::InvalidDigest {
                index: 1
            }))
        );
    }
}

#[test]
fn verified_segment_digests_match_gc_and_detect_substituted_content() {
    let media = [segment(0, A), segment(1, B)];
    let renditions: &[&[Segment]] = &[&media];
    let record = inventory(recording(1), renditions);
    let fence = record.fence;
    let authorize = |id| (id == fence.recording).then_some(fence);
    let manifest =
        build_segment_manifest(fence.recording, fence.authority, &media, authorize).unwrap();
    let mut observed = [
        ManifestEntry {
            filename: "seg-00000000000000000000.m4s".into(),
            segment: segment(0, A),
        },
        ManifestEntry {
            filename: "seg-00000000000000000001.m4s".into(),
            segment: segment(1, B),
        },
    ];
    // These ASCII payloads are unchanged by the v1 command escaping rules.
    let measure = |bytes: &str| Digest::from_hex(&request_digest_v1(bytes)).unwrap();
    let verify = |entries: &[ManifestEntry], second: &str| {
        manifest.verify(entries, authorize, |id, name| {
            assert_eq!(id, fence.recording);
            match name {
                "seg-00000000000000000000.m4s" => Some(measure("abc")),
                "seg-00000000000000000001.m4s" => Some(measure(second)),
                _ => None,
            }
        })
    };
    assert_eq!(verify(&observed, "def"), Ok(()));
    assert_eq!(
        candidates(&[record], SWEEP_AT, |_| OtherReferences::Clear),
        Ok(vec![measure("abc"), measure("def")])
    );
    assert_eq!(
        verify(&observed, "deg"),
        Err(ManifestError::UnverifiedContent { index: 1 })
    );
    observed[1].segment.sha256 = request_digest_v1("deg");
    assert_eq!(
        manifest.verify(&observed, authorize, |_, _| unreachable!()),
        Err(ManifestError::EntryMismatch { index: 1 })
    );
}
