use std::io::{Read, Write};

use setjoin_contracts::ids::{NodeId, VersionId};
use zip::{write::SimpleFileOptions, ZipWriter};

use super::*;

#[path = "../../tests/support/deck.rs"]
mod fixture;
use fixture::deck;

const FIRST: SlideId = SlideId(256);
const HIDE: Edit<'static> = Edit::SetHidden {
    slide: FIRST,
    hidden: true,
};

fn pin(bytes: &[u8]) -> Pin {
    Pin {
        scope: DeckScope {
            tenant_id: 1,
            deck_id: NodeId::new(2).unwrap(),
            source_version: VersionId::new(3).unwrap(),
        },
        space: SpaceId::new(4).unwrap(),
        source_sha256: digest(bytes),
    }
}

fn editable(bytes: &[u8]) -> PresentationDocument {
    pptx::open(bytes.to_vec()).into_editable().unwrap()
}

fn ready(bytes: &[u8], edits: &[Edit<'_>]) -> Plan {
    let base = pin(bytes);
    let Outcome::Ready(result) = plan(base, bytes, base, edits).unwrap() else {
        panic!("synthetic deck should be editable")
    };
    result
}

fn refused(bytes: &[u8], edits: &[Edit<'_>], reason: Error) {
    let base = pin(bytes);
    assert_eq!(plan(base, bytes, base, edits).err(), Some(reason));
}

fn title<'a>(slide: SlideId, runs: &'a [&'a str]) -> Edit<'a> {
    Edit::SetRuns {
        slide,
        object: ObjectId(2),
        paragraph: 0,
        runs,
    }
}

#[test]
fn three_slide_original_reopens_and_remains_editable_by_identity() {
    let mut seed = editable(&deck(None));
    let third = seed.add_slide().unwrap();
    let source = seed.to_bytes().unwrap();
    let mut candidate = editable(&source);
    let original = candidate.snapshot();
    let added = candidate.add_slide().unwrap();
    candidate
        .set_paragraph_text(added, ObjectId(2), 0, "New title")
        .unwrap();
    let copy = candidate.duplicate_slide(FIRST).unwrap();
    candidate
        .set_paragraph_text(copy, ObjectId(2), 0, "Plan & 预算")
        .unwrap();
    candidate.move_slide(1, 3).unwrap();
    candidate.set_slide_hidden(third, true).unwrap();
    let bytes = candidate.to_bytes().unwrap();

    // The candidate was prepared directly, without any history navigation.
    let mut edits = vec![
        Edit::Add { id: added },
        title(added, &["New title"]),
        Edit::Duplicate {
            source: FIRST,
            id: copy,
        },
        title(copy, &["Plan & 预算"]),
        Edit::Move { slide: copy, to: 3 },
        Edit::SetHidden {
            slide: third,
            hidden: true,
        },
    ];
    edits.extend([Edit::Undo; 6]);
    edits.extend([Edit::Redo; 6]);
    let planned = ready(&source, &edits);
    assert_eq!(planned.expected_sha256(), digest(&bytes));
    let mut reopened = planned.verify(pin(&source), &bytes).unwrap();
    let saved = reopened.snapshot();
    assert!(!saved.can_undo && !saved.can_redo);
    assert_eq!(saved.theme_sha256, original.theme_sha256);
    let order: Vec<_> = saved
        .slides
        .iter()
        .map(|s| (s.id.get(), s.hidden))
        .collect();
    assert_eq!(
        order,
        [
            (256, false),
            (257, true),
            (258, true),
            (260, false),
            (259, false)
        ]
    );
    let mut sections = original.sections.clone();
    sections[1].slide_ids.extend([copy, added]);
    assert_eq!(saved.sections, sections);
    assert_eq!(saved.slides[0], original.slides[0]);
    assert_eq!(saved.slides[1], original.slides[1]);
    let shape = &saved.slides[3].shapes[0];
    assert_eq!(shape.id, ObjectId(2));
    assert_eq!(shape.name, "Title");
    assert_eq!(shape.paragraphs[0].text, "Plan & 预算");
    assert_eq!(saved.slides[4].shapes[0].paragraphs[0].text, "New title");
    reopened
        .set_paragraph_text(copy, shape.id, 0, "Continued")
        .unwrap();
    let continued = editable(&reopened.to_bytes().unwrap()).snapshot();
    assert_eq!(
        continued.slides[3].shapes[0].paragraphs[0].text,
        "Continued"
    );
    assert_eq!(continued.slides[0], original.slides[0]);
    assert_eq!(candidate.original_bytes(), source);
}

#[test]
fn undo_keeps_redo_across_no_ops_but_never_retargets_abandoned_ids() {
    let source = deck(None);
    let add = Edit::Add { id: SlideId(258) };
    let no_op = Edit::Move {
        slide: FIRST,
        to: 0,
    };
    let replayed = ready(&source, &[add, Edit::Undo, no_op, Edit::Redo]);
    assert_eq!(
        replayed.expected_sha256(),
        ready(&source, &[add]).expected_sha256()
    );
    let branched = ready(&source, &[add, Edit::Undo, HIDE]);
    assert_eq!(
        branched.expected_sha256(),
        ready(&source, &[HIDE]).expected_sha256()
    );
    refused(
        &source,
        &[add, Edit::Undo, HIDE, Edit::Redo],
        Error::InvalidHistory,
    );
    refused(&source, &[Edit::Undo], Error::InvalidHistory);
    refused(&source, &[Edit::Redo], Error::InvalidHistory);
    let reuse = Edit::Duplicate {
        source: FIRST,
        id: SlideId(258),
    };
    refused(&source, &[add, Edit::Undo, reuse], Error::SlideIdentity);
    refused(
        &source,
        &[Edit::Add { id: SlideId(999) }],
        Error::SlideIdentity,
    );
}

#[test]
fn pin_is_required_at_both_boundaries_even_for_identical_packages() {
    let source = deck(None);
    let base = pin(&source);
    let planned = ready(&source, &[HIDE]);
    let mut doc = editable(&source);
    doc.set_slide_hidden(FIRST, true).unwrap();
    let bytes = doc.to_bytes().unwrap();
    let mut alternatives = [base; 5];
    alternatives[0].scope.tenant_id = 10;
    alternatives[1].scope.deck_id = NodeId::new(11).unwrap();
    alternatives[2].scope.source_version = VersionId::new(12).unwrap();
    alternatives[3].space = SpaceId::new(13).unwrap();
    alternatives[4].source_sha256 = digest(&bytes);
    for other in alternatives {
        assert_eq!(
            plan(base, &source, other, &[HIDE]).err(),
            Some(Error::WrongPin)
        );
        assert_eq!(planned.verify(other, &bytes).err(), Some(Error::WrongPin));
    }
    let mut invalid = base;
    invalid.scope.tenant_id = 0;
    assert_eq!(
        plan(invalid, &source, invalid, &[HIDE]).err(),
        Some(Error::WrongPin)
    );
    assert_eq!(
        plan(base, &bytes, base, &[HIDE]).err(),
        Some(Error::WrongPin)
    );
}

#[test]
fn unsupported_original_preempts_edits_and_keeps_exact_recovery_bytes() {
    for source in [
        deck(Some("ppt/media/image1.png")),
        deck(Some("ppt/vbaProject.bin")),
        b"bad zip".to_vec(),
    ] {
        let base = pin(&source);
        let Outcome::ReadOnly(refusal) = plan(base, &source, base, &[Edit::Undo]).unwrap() else {
            panic!("unsupported input received a save plan")
        };
        assert!(!refusal.reasons().is_empty());
        assert_eq!(refusal.original_sha256(), crate::token_hash_bytes(&source));
        assert_eq!(refusal.into_original_bytes(), source);
    }
}

// Rewrite one synthetic XML part and normalize the archive with the engine
// so that a ZIP metadata difference alone cannot account for a rejection.
fn change_part(bytes: &[u8], target: &str, old: &str, new: &str) -> Vec<u8> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let mut changed = false;
    for index in 0..archive.len() {
        let mut part = archive.by_index(index).unwrap();
        let name = part.name().unwrap().into_owned();
        let mut xml = String::new();
        part.read_to_string(&mut xml).unwrap();
        if name == target {
            assert!(xml.contains(old));
            xml = xml.replacen(old, new, 1);
            changed = true;
        }
        writer
            .start_file(name, SimpleFileOptions::default())
            .unwrap();
        writer.write_all(xml.as_bytes()).unwrap();
    }
    assert!(changed);
    editable(&writer.finish().unwrap().into_inner())
        .to_bytes()
        .unwrap()
}

#[test]
fn matching_display_text_cannot_hide_changed_run_boundaries() {
    let source = change_part(
        &deck(None),
        "ppt/slides/slide1.xml",
        "Slide 1",
        r#"Slide </a:t></a:r><a:r><a:rPr b="1"/><a:t>1"#,
    );
    let planned = ready(&source, &[title(FIRST, &["Revised ", "plan"])]);
    let mut doc = editable(&source);
    doc.set_paragraph_runs(FIRST, ObjectId(2), 0, &["Revised ", "plan"])
        .unwrap();
    let saved = planned
        .verify(pin(&source), &doc.to_bytes().unwrap())
        .unwrap();
    let snapshot = saved.snapshot();
    let paragraph = &snapshot.slides[0].shapes[0].paragraphs[0];
    assert_eq!(paragraph.run_texts, ["Revised ", "plan"]);
    doc.set_paragraph_runs(FIRST, ObjectId(2), 0, &["Revised p", "lan"])
        .unwrap();
    assert_eq!(
        doc.snapshot().slides[0].shapes[0].paragraphs[0].text,
        paragraph.text
    );
    assert_eq!(
        planned.verify(pin(&source), &doc.to_bytes().unwrap()).err(),
        Some(Error::CandidateMismatch)
    );
}

#[test]
fn unlogged_edits_fail_even_when_relationship_drift_is_invisible_in_snapshots() {
    let source = deck(None);
    let planned = ready(&source, &[HIDE]);
    let mut doc = editable(&source);
    doc.set_slide_hidden(FIRST, true).unwrap();
    let bytes = doc.to_bytes().unwrap();
    let rels = change_part(&bytes, "ppt/slides/_rels/slide1.xml.rels", "rId1", "rId7");
    assert_eq!(editable(&rels).snapshot(), editable(&bytes).snapshot());
    for other in [
        rels,
        change_part(&bytes, "ppt/theme/theme1.xml", "Original", "Replacement"),
        change_part(&bytes, "ppt/presentation.xml", "First", "Changed"),
        change_part(&bytes, "ppt/slides/slide1.xml", "Slide 1", "Changed"),
        change_part(&bytes, "ppt/slides/slide2.xml", "id=\"2\"", "id=\"6\""),
        editable(&source).to_bytes().unwrap(),
        deck(Some("ppt/media/image1.png")),
    ] {
        assert_eq!(
            planned.verify(pin(&source), &other).err(),
            Some(Error::CandidateMismatch)
        );
    }
}

#[test]
fn invalid_edits_and_limits_never_yield_a_partial_plan() {
    let source = deck(None);
    refused(&source, &[], Error::InvalidEdit);
    for edit in [
        Edit::Move {
            slide: FIRST,
            to: usize::MAX,
        },
        Edit::Move {
            slide: SlideId(999),
            to: 0,
        },
        Edit::SetRuns {
            slide: FIRST,
            object: ObjectId(99),
            paragraph: 0,
            runs: &["x"],
        },
        title(FIRST, &["bad\0text"]),
        title(FIRST, &[]),
        title(FIRST, &["one", "extra"]),
    ] {
        refused(&source, &[HIDE, edit], Error::InvalidEdit);
    }
    refused(&source, &[HIDE; MAX_EDITS + 1], Error::Limit);
    refused(&source, &[title(FIRST, &[""; MAX_RUNS + 1])], Error::Limit);
    let text = "a".repeat(MAX_TEXT_BYTES);
    refused(&source, &[title(FIRST, &[&text, "b"])], Error::Limit);
    let mut budget = 1;
    assert_eq!(
        checkpoint(&editable(&source), &mut budget),
        Err(Error::Limit)
    );
}
