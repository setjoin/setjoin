//! P09–P11 (#1066–#1068) exercise native exports and shared Drive heads in memory.
//! Durable publication and sealed launches belong to the per-format database tests.

#[path = "support/deck.rs"]
mod deck;
mod support;

use std::io::{Cursor, Read, Write};

use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_mime::office::{
    assess_office_open, AdmissionOutcome, AdmissionReason, FallbackPath, Integrity,
    OfficePreflightRequest, OriginalLocator, PermissionFacts, PermissionState,
};
use setjoin_office::{
    docx_drive_handoff_guard as docx, pptx_coauthor_policy::DeckScope,
    pptx_drive_handoff_guard as pptx, pptx_handoff, pptx_roundtrip,
    xlsx_drive_handoff_guard as xlsx, xlsx_handoff,
};
use setjoin_office_docx::{Document, EditError, ReadOnlyReason, SaveError};
use setjoin_presentation_format::{self as slides, ObjectId, ReadOnlyCode, SlideId};
use setjoin_spreadsheet::{CellAddr, CellValue, Workbook};
use sha2::{Digest as _, Sha256};
use zip::{write::SimpleFileOptions, ZipArchive, ZipWriter};

fn version(id: i64) -> VersionId {
    VersionId::new(id).unwrap()
}

fn base() -> docx::VersionScope {
    docx::VersionScope {
        tenant_id: 1,
        space_id: SpaceId::new(2).unwrap(),
        file_id: NodeId::new(3).unwrap(),
        version_id: version(7),
    }
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[test]
fn p09_docx_only_the_review_preserving_export_advances_the_pinned_base() {
    let source = support::package(support::BODY, None);
    let mut doc = Document::open(&source).unwrap();
    doc.set_run_text(0, 0, "Reviewed & approved").unwrap();
    let export = doc.save().unwrap();
    let digest = sha256(&export);
    let mut head = docx::DriveHead {
        current: base(),
        file_name: "Review.docx",
    };
    let mut edit = docx::Handoff {
        base: head.current,
        grant_epoch: 5,
        mime: support::MIME,
        sha256: &digest,
        byte_length: export.len() as u64,
        bytes: &export,
        review_metadata_retained: false,
    };
    assert_eq!(
        head.validate_and_advance(&edit, Some(5), version(11)),
        Err(docx::Refusal::ReviewMetadataLost)
    );
    assert_eq!(head.current, base());
    edit.review_metadata_retained = true;
    assert_eq!(
        head.validate_and_advance(&edit, None, version(11)),
        Err(docx::Refusal::GrantDenied)
    );
    assert_eq!(head.current, base());
    let source_digest = sha256(&source);
    let stale_digest = docx::Handoff {
        sha256: &source_digest,
        ..edit
    };
    assert_eq!(
        head.validate_and_advance(&stale_digest, Some(5), version(11)),
        Err(docx::Refusal::DigestMismatch)
    );
    assert_eq!(head.current, base());

    let saved = docx::VersionScope {
        version_id: version(11),
        ..base()
    };
    assert_eq!(
        head.validate_and_advance(&edit, Some(5), saved.version_id),
        Ok(saved)
    );
    assert_eq!(head.current, saved);
    assert_eq!(
        head.validate_and_advance(&edit, Some(5), version(12)),
        Err(docx::Refusal::BaseVersionConflict)
    );
    assert_eq!(head.current, saved);
    assert_eq!(edit.base, base());
    let reopened = Document::open(edit.bytes).unwrap();
    let paragraphs = reopened.paragraphs().unwrap();
    assert_eq!(paragraphs[0].text(), "Reviewed & approved");
    assert!(paragraphs[0].runs()[0].style().bold);
    assert_eq!(paragraphs[1].text(), "untouched");
    let original = Document::open(&source).unwrap();
    assert_eq!(original.paragraphs().unwrap()[0].text(), "original");
}

#[test]
fn p09_docx_tracked_changes_keep_their_reasons_through_edit_and_save_refusals() {
    let source = support::package(
        r#"<w:p><w:ins w:id="1" w:author="Reviewer"><w:r><w:t>draft</w:t></w:r></w:ins></w:p>"#,
        None,
    );
    let original = source.clone();
    let mut doc = Document::open(&source).unwrap();
    let reasons = doc.read_only_reasons().to_vec();
    assert!(reasons
        .iter()
        .any(|reason| matches!(reason, ReadOnlyReason::TrackedChanges(_))));
    assert_eq!(
        doc.set_paragraph_text(0, "flattened"),
        Err(EditError::ReadOnly {
            reasons: reasons.clone()
        })
    );
    assert!(!doc.is_modified());
    assert_eq!(doc.save(), Err(SaveError::ReadOnly { reasons }));
    assert_eq!(source, original);
}

fn workbook() -> Vec<u8> {
    let mut book = Workbook::with_sheet_name("Budget").unwrap();
    book.set_cell_value(0, CellAddr::from_a1("A1").unwrap(), CellValue::Number(7.0))
        .unwrap();
    book.set_formula(0, CellAddr::from_a1("B1").unwrap(), "A1*2")
        .unwrap();
    book.recalculate().unwrap();
    book.to_bytes().unwrap()
}

#[test]
fn p10_xlsx_verified_version_keeps_the_recalculated_formula_and_grant() {
    let source = workbook();
    let mut book = Workbook::from_bytes(&source).unwrap();
    let total = CellAddr::from_a1("B1").unwrap();
    book.set_cell_value(0, CellAddr::from_a1("A1").unwrap(), CellValue::Number(11.0))
        .unwrap();
    book.recalculate().unwrap();
    let export = book.to_bytes().unwrap();
    let file = xlsx::FileScope {
        tenant_id: base().tenant_id,
        space_id: base().space_id,
        file_node_id: base().file_id,
    };
    let grant = xlsx::WriteGrant {
        file,
        actor_id: ActorId::new(4).unwrap(),
        epoch: 5,
    };
    let edit = xlsx::Handoff {
        grant,
        base_version_id: base().version_id,
        filename: "Budget.xlsx",
        content_type: xlsx_handoff::CONTENT_TYPE,
        sha256: Digest(Sha256::digest(&export).into()),
        byte_len: export.len(),
        formula_cache: xlsx::FormulaCache::Fresh,
    };
    let mut head = xlsx::DriveHead::new(file, edit.base_version_id).unwrap();
    let mut altered = export.clone();
    altered[0] ^= 1;
    for (live, bytes, reason) in [
        (None, &export, xlsx::Refusal::GrantMismatch),
        (Some(grant), &altered, xlsx::Refusal::DigestMismatch),
    ] {
        assert_eq!(
            head.validate_and_advance(live, version(11), edit, bytes)
                .err(),
            Some(reason)
        );
        assert_eq!(head.version_id(), edit.base_version_id);
    }
    let saved = head
        .validate_and_advance(Some(grant), version(11), edit, &export)
        .unwrap();
    assert_eq!(saved.version_id(), version(11));
    assert_eq!(head.version_id(), saved.version_id());
    assert_eq!(saved.handoff(), &edit);
    assert_eq!(saved.bytes(), export);
    assert_eq!(
        head.validate_and_advance(Some(grant), version(12), edit, &export)
            .err(),
        Some(xlsx::Refusal::BaseConflict)
    );
    assert_eq!(head.version_id(), saved.version_id());
    let reopened = Workbook::from_bytes(saved.bytes()).unwrap();
    let cell = reopened.cell(0, total).unwrap();
    assert_eq!(cell.formula.as_deref(), Some("A1*2"));
    assert_eq!(cell.cached, Some(CellValue::Number(22.0)));
    assert_eq!(
        reopened.evaluate_cell(0, total).unwrap(),
        CellValue::Number(22.0)
    );
    let original = Workbook::from_bytes(&source).unwrap();
    assert_eq!(
        original.evaluate_cell(0, total).unwrap(),
        CellValue::Number(14.0)
    );
}

fn protected_workbook() -> Vec<u8> {
    let mut input = ZipArchive::new(Cursor::new(workbook())).unwrap();
    let mut output = ZipWriter::new(Cursor::new(Vec::new()));
    for i in 0..input.len() {
        let mut part = input.by_index(i).unwrap();
        let name = part.name().unwrap().into_owned();
        output
            .start_file(name.as_str(), SimpleFileOptions::DEFAULT)
            .unwrap();
        if name == "xl/worksheets/sheet1.xml" {
            let mut xml = String::new();
            part.read_to_string(&mut xml).unwrap();
            let protected = xml.replace(
                "</sheetData>",
                r#"</sheetData><sheetProtection sheet="1"/>"#,
            );
            output.write_all(protected.as_bytes()).unwrap();
        } else {
            std::io::copy(&mut part, &mut output).unwrap();
        }
    }
    output.finish().unwrap().into_inner()
}

#[test]
fn p10_xlsx_sheet_protection_prevents_writeback_even_with_edit_permission() {
    let source = protected_workbook();
    assert_read_only(
        "Budget.xlsx",
        xlsx_handoff::CONTENT_TYPE,
        &source,
        PermissionState::Allowed,
        AdmissionReason::ProtectionPresent,
    );
    assert!(matches!(
        Workbook::from_bytes(&source),
        Err(setjoin_spreadsheet::Error::Unsupported(_))
    ));
}

fn deck_head() -> pptx::DriveHead<'static> {
    pptx::DriveHead {
        file: pptx::File {
            tenant_id: base().tenant_id,
            space_id: base().space_id,
            file_id: base().file_id,
            name: "Review.pptx",
            content_type: pptx_handoff::CONTENT_TYPE,
        },
        version_id: base().version_id,
        write_grant: Some(pptx::WriteGrant {
            actor_id: ActorId::new(4).unwrap(),
            grant_epoch: 5,
        }),
    }
}

fn deck_export<'a>(head: &pptx::DriveHead<'a>, bytes: &[u8], digest: &'a str) -> pptx::Handoff<'a> {
    pptx::Handoff {
        file: head.file,
        base_version_id: head.version_id,
        grant: head.write_grant.unwrap(),
        byte_len: bytes.len() as u64,
        sha256: digest,
    }
}

#[test]
fn p11_pptx_rechecks_authority_and_base_after_validating_both_exports() {
    let source = deck::deck(None);
    let mut doc = slides::open(source.clone()).into_editable().unwrap();
    let original = doc.snapshot();
    let mut head = deck_head();
    doc.set_paragraph_text(SlideId(256), ObjectId(2), 0, "Approved")
        .unwrap();
    let first = doc.to_bytes().unwrap();
    let digest = sha256(&first);
    let pin = deck_export(&head, &first, &digest);
    let accepted = pptx::validate(&head, pin, version(11), &first).unwrap();
    doc.set_paragraph_text(SlideId(256), ObjectId(2), 0, "Competing edit")
        .unwrap();
    let second = doc.to_bytes().unwrap();
    let other_digest = sha256(&second);
    let other = deck_export(&head, &second, &other_digest);
    let mismatched = pptx::Handoff {
        sha256: pin.sha256,
        ..other
    };
    assert_eq!(
        pptx::validate(&head, mismatched, version(12), &second).err(),
        Some(pptx::Error::DigestMismatch)
    );
    let competing = pptx::validate(&head, other, version(12), &second).unwrap();
    assert_eq!(head.version_id, pin.base_version_id);
    head.write_grant = None;
    assert_eq!(
        competing.compare_and_swap(&mut head),
        Err(pptx::Error::GrantDenied)
    );
    assert_eq!(head.version_id, pin.base_version_id);
    head.write_grant = Some(pin.grant);
    accepted.compare_and_swap(&mut head).unwrap();
    assert_eq!(head.version_id, version(11));
    assert_eq!(
        competing.compare_and_swap(&mut head),
        Err(pptx::Error::VersionConflict)
    );
    assert_eq!(head.version_id, accepted.version_id());
    assert_eq!(accepted.handoff(), pin);
    assert_eq!(doc.original_bytes(), source);
    let saved = slides::open(accepted.bytes().to_vec())
        .into_editable()
        .unwrap()
        .snapshot();
    assert_eq!(saved.slides[0].shapes[0].paragraphs[0].text, "Approved");
    assert_eq!(saved.slides[1], original.slides[1]);
    assert_eq!(saved.sections, original.sections);
    assert_eq!(saved.theme_sha256, original.theme_sha256);
}

#[test]
fn p11_pptx_read_only_recovery_preserves_bytes_but_cannot_publish_them() {
    let head = deck_head();
    let source = deck::deck(Some("ppt/vbaProject.bin"));
    let digest = sha256(&source);
    let pin = deck_export(&head, &source, &digest);
    let base = pptx_roundtrip::Pin {
        scope: DeckScope {
            tenant_id: pin.file.tenant_id,
            deck_id: pin.file.file_id,
            source_version: pin.base_version_id,
        },
        space: pin.file.space_id,
        source_sha256: Digest::from_hex(&digest).unwrap(),
    };
    let edit = pptx_roundtrip::Edit::SetHidden {
        slide: SlideId(256),
        hidden: true,
    };
    let pptx_roundtrip::Outcome::ReadOnly(recovery) =
        pptx_roundtrip::plan(base, &source, base, &[edit]).unwrap()
    else {
        panic!("macro-bearing deck received an edit plan")
    };
    assert!(recovery.has_code(ReadOnlyCode::MacroEnabled));
    assert_eq!(recovery.original_sha256(), digest);
    assert_eq!(recovery.original_bytes(), source);
    assert_eq!(
        pptx::validate(&head, pin, version(11), recovery.original_bytes()).err(),
        Some(pptx::Error::InvalidPackage)
    );
    assert_eq!(head.version_id, pin.base_version_id);
    assert_eq!(recovery.into_original_bytes(), source);
}

fn assert_read_only(
    name: &str,
    mime: &str,
    source: &[u8],
    edit: PermissionState,
    reason: AdmissionReason,
) {
    let original = OriginalLocator {
        space_id: base().space_id.get(),
        node_id: base().file_id.get(),
        version_id: base().version_id.get(),
        content_sha256: sha256(source),
    };
    let downloaded = source.to_vec();
    let report = assess_office_open(&OfficePreflightRequest {
        original: &original,
        display_name: name,
        declared_mime: Some(mime),
        declared_size: Some(source.len() as u64),
        bytes: &downloaded,
        permissions: PermissionFacts {
            read: PermissionState::Allowed,
            edit,
            download: PermissionState::Denied,
        },
    });
    assert_eq!(report.outcome, AdmissionOutcome::ReadOnly, "{name}");
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(report.reasons, [reason]);
    assert_eq!(report.fallbacks, [FallbackPath::ViewReadOnly]);
    assert_eq!(report.original, original);
    assert_eq!(
        report.actual_sha256.as_ref(),
        Some(&original.content_sha256)
    );
    assert_eq!(report.writeback.base_version_id, original.version_id);
    assert!(!report.writeback.permitted);
    assert!(!report.writeback.overwrite_original);
    assert_eq!(downloaded, source);
}

#[test]
fn read_only_drive_access_preserves_each_original_without_offering_a_copy() {
    for (name, mime, bytes) in [
        (
            "Review.docx",
            support::MIME,
            support::package(support::BODY, None),
        ),
        ("Budget.xlsx", xlsx_handoff::CONTENT_TYPE, workbook()),
        ("Review.pptx", pptx_handoff::CONTENT_TYPE, deck::deck(None)),
    ] {
        assert_read_only(
            name,
            mime,
            &bytes,
            PermissionState::Denied,
            AdmissionReason::EditPermissionDenied,
        );
    }
}
