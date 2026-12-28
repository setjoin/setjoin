//! P11 (#1068) from a native deck export to the in-memory Drive head.

#[path = "support/deck.rs"]
mod fixture;

use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_office::{
    pptx_coauthor_policy::DeckScope,
    pptx_drive_handoff_guard::{validate, DriveHead, Error, File, Handoff, WriteGrant},
    pptx_handoff::CONTENT_TYPE,
    pptx_roundtrip::{plan, Edit, Outcome, Pin},
    token_hash_bytes,
};
use setjoin_presentation_format::{open, ObjectId, SlideId};

fn version(id: i64) -> VersionId {
    VersionId::new(id).unwrap()
}

fn head() -> DriveHead<'static> {
    DriveHead {
        file: File {
            tenant_id: 11,
            space_id: SpaceId::new(12).unwrap(),
            file_id: NodeId::new(13).unwrap(),
            name: "Review.PpTx",
            content_type: CONTENT_TYPE,
        },
        version_id: version(41),
        write_grant: Some(WriteGrant {
            actor_id: ActorId::new(14).unwrap(),
            grant_epoch: 7,
        }),
    }
}

fn pin<'a>(base: &DriveHead<'a>, export: &[u8], sha256: &'a str) -> Handoff<'a> {
    Handoff {
        file: base.file,
        base_version_id: base.version_id,
        grant: base.write_grant.unwrap(),
        byte_len: export.len() as u64,
        sha256,
    }
}

#[test]
fn published_export_matches_the_edit_log_across_a_section_move() {
    let mut live = head();
    let source = fixture::deck(None);
    let base = Pin {
        scope: DeckScope {
            tenant_id: live.file.tenant_id,
            deck_id: live.file.file_id,
            source_version: live.version_id,
        },
        space: live.file.space_id,
        source_sha256: Digest::from_hex(&token_hash_bytes(&source)).unwrap(),
    };
    let mut doc = open(source.clone()).into_editable().unwrap();
    let original = doc.snapshot();
    let copy = doc.duplicate_slide(SlideId(256)).unwrap();
    doc.move_slide(1, 2).unwrap();
    doc.set_paragraph_text(copy, ObjectId(2), 0, "Costs & risks")
        .unwrap();
    let export = doc.to_bytes().unwrap();
    let sha = token_hash_bytes(&export);

    // Replay by slide ID independently of the editor's positional move.
    let edits = [
        Edit::Duplicate {
            source: SlideId(256),
            id: SlideId(258),
        },
        Edit::Move {
            slide: SlideId(258),
            to: 2,
        },
        Edit::SetRuns {
            slide: SlideId(258),
            object: ObjectId(2),
            paragraph: 0,
            runs: &["Costs & risks"],
        },
    ];
    let Outcome::Ready(plan) = plan(base, &source, base, &edits).unwrap() else {
        panic!("the two-section fixture must be editable")
    };
    assert_eq!(plan.expected_sha256(), Digest::from_hex(&sha).unwrap());
    let binding = pin(&live, &export, &sha);
    let candidate = validate(&live, binding, version(53), &export).unwrap();
    let retry = validate(&live, binding, version(54), &export).unwrap();
    assert_eq!(live, head());
    assert_eq!(candidate.handoff(), binding);
    assert_eq!(candidate.version_id(), version(53));
    assert_eq!(candidate.bytes(), export.as_slice());

    candidate.compare_and_swap(&mut live).unwrap();
    let published = DriveHead {
        version_id: version(53),
        ..head()
    };
    assert_eq!(live, published);
    assert_eq!(
        candidate.compare_and_swap(&mut live),
        Err(Error::VersionConflict)
    );
    assert_eq!(
        retry.compare_and_swap(&mut live),
        Err(Error::VersionConflict)
    );
    assert_eq!(
        validate(&live, binding, version(54), &export).err(),
        Some(Error::VersionConflict)
    );
    assert_eq!(live, published);

    let saved = plan.verify(base, candidate.bytes()).unwrap().snapshot();
    let mut sections = original.sections;
    sections[1].slide_ids.push(SlideId(258));
    assert_eq!(saved.sections, sections);
    assert_eq!(saved.slides.len(), 3);
    assert_eq!(saved.slides[..2], original.slides[..]);
    assert_eq!(saved.slides[2].id, SlideId(258));
    assert_eq!(
        saved.slides[2].shapes[0].paragraphs[0].text,
        "Costs & risks"
    );
    assert_eq!(saved.theme_sha256, original.theme_sha256);
    assert!(!saved.can_undo && !saved.can_redo);
    assert_eq!(doc.original_bytes(), source);
}

#[test]
fn reissuing_a_grant_to_the_same_actor_requires_a_fresh_candidate() {
    let mut live = head();
    let bytes = fixture::deck(None);
    let sha = token_hash_bytes(&bytes);
    let old = pin(&live, &bytes, &sha);
    let pending = validate(&live, old, version(57), &bytes).unwrap();
    let renewed = WriteGrant {
        grant_epoch: old.grant.grant_epoch + 1,
        ..old.grant
    };
    for grant in [
        None,
        Some(WriteGrant {
            actor_id: ActorId::new(15).unwrap(),
            ..old.grant
        }),
        Some(renewed),
    ] {
        live.write_grant = grant;
        let before = DriveHead { ..live };
        assert_eq!(
            validate(&live, old, version(58), &bytes).err(),
            Some(Error::GrantDenied)
        );
        assert_eq!(pending.compare_and_swap(&mut live), Err(Error::GrantDenied));
        assert_eq!(live, before);
    }

    let fresh = pin(&live, &bytes, &sha);
    assert_eq!(fresh.grant, renewed);
    let accepted = validate(&live, fresh, version(59), &bytes).unwrap();
    accepted.compare_and_swap(&mut live).unwrap();
    assert_eq!(live.version_id, version(59));
    assert_eq!(live.write_grant, Some(renewed));
}

#[test]
fn a_case_only_rename_or_scope_change_invalidates_a_pending_save() {
    let bytes = fixture::deck(None);
    let sha = token_hash_bytes(&bytes);
    let binding = pin(&head(), &bytes, &sha);
    let pending = validate(&head(), binding, version(42), &bytes).unwrap();
    let file = binding.file;
    for changed in [
        File {
            name: "Review.pptx",
            ..file
        },
        File {
            tenant_id: 21,
            ..file
        },
        File {
            space_id: SpaceId::new(22).unwrap(),
            ..file
        },
        File {
            file_id: NodeId::new(23).unwrap(),
            ..file
        },
        File {
            content_type: "application/zip",
            ..file
        },
    ] {
        let mut live = DriveHead {
            file: changed,
            ..head()
        };
        let before = DriveHead { ..live };
        assert_eq!(
            validate(&live, binding, version(42), &bytes).err(),
            Some(Error::WrongScope)
        );
        assert_eq!(pending.compare_and_swap(&mut live), Err(Error::WrongScope));
        assert_eq!(live, before);
    }
}

#[test]
fn matching_drive_metadata_still_requires_a_pptx_filename_and_mime_type() {
    let bytes = fixture::deck(None);
    let sha = token_hash_bytes(&bytes);
    for (name, content_type) in [
        ("Review.pptx", "application/zip"),
        ("Review.pptx.pptm", CONTENT_TYPE),
        ("Review:presentation.pptx", CONTENT_TYPE),
        ("   .pptx", CONTENT_TYPE),
    ] {
        let mut live = head();
        live.file.name = name;
        live.file.content_type = content_type;
        let binding = pin(&live, &bytes, &sha);
        assert_eq!(
            validate(&live, binding, version(42), &bytes).err(),
            Some(Error::WrongFormat),
            "{name} with {content_type}"
        );
    }
}

#[test]
fn matching_slides_cannot_substitute_for_the_pinned_archive() {
    let mut live = head();
    let source = fixture::deck(None);
    let doc = open(source.clone()).into_editable().unwrap();
    // The fixture stores its XML verbatim. The native writer compresses it.
    let export = doc.to_bytes().unwrap();
    let reopened = open(export.clone()).into_editable().unwrap();
    assert_eq!(reopened.snapshot(), doc.snapshot());
    assert_ne!(reopened.original_sha256(), doc.original_sha256());

    let binding = pin(&live, &export, reopened.original_sha256());
    let substituted = Handoff {
        byte_len: source.len() as u64,
        ..binding
    };
    assert_eq!(
        validate(&live, substituted, version(42), &source).err(),
        Some(Error::DigestMismatch)
    );
    let partial = &export[..export.len() / 2];
    assert_eq!(
        validate(&live, binding, version(42), partial).err(),
        Some(Error::InvalidLength)
    );
    let partial_sha = token_hash_bytes(partial);
    let rehashed = pin(&live, partial, &partial_sha);
    assert_eq!(
        validate(&live, rehashed, version(42), partial).err(),
        Some(Error::InvalidPackage)
    );
    for id in [40, 41] {
        assert_eq!(
            validate(&live, binding, version(id), &export).err(),
            Some(Error::NonIncreasingVersion)
        );
    }
    assert_eq!(live, head());
    let complete = validate(&live, binding, version(42), &export).unwrap();
    complete.compare_and_swap(&mut live).unwrap();
    assert_eq!(live.version_id, version(42));
    assert_eq!(complete.bytes(), export.as_slice());
}
