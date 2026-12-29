//! In-memory contract export with viewer fonts and synthetic embedding evidence.

mod support;

use setjoin_contracts::ids::{Digest, Generation, MailboxId, NodeId, SpaceId, VersionId};
use setjoin_office::{
    coauthor::{DocumentId, ParagraphId},
    docx_cjk_pagination::{self as cjk, Plan, Scope, Snapshot},
    docx_contract_pdf_gate::{
        preflight, ExportedFont, Font, GateError, Page, Pagination, PdfEvidence, SignatureBlock,
        SourceRevision, Warning,
    },
    docx_notes_bibliography::{
        CitationProblem, Deletion, IntegrityError, Inventory, NoteId, NoteKind, MAX_CITATIONS,
        MAX_KEY_BYTES, MAX_NOTE_REFERENCES, MAX_SOURCES,
    },
};
use setjoin_office_docx::{
    export_layout_pdf,
    pagination::{
        FontMetricsTable, Layout, LayoutConfig, LayoutDocument, LayoutParagraph, LayoutRun,
        Margins, Orientation, PageStartCause, PaperSize, Section, SYNTHETIC_CJK_FONT,
    },
    redline_review_gate::{evaluate, Access, Blocker},
    review::{Attribution, ReviewDocument, RevisionKind},
    PageRange, PdfExportOptions,
};
use sha2::{Digest as _, Sha256};

const CLAUSE: ParagraphId = ParagraphId(17);
const SIGNATURE: ParagraphId = ParagraphId(9);
const IDS: [ParagraphId; 3] = [ParagraphId(42), CLAUSE, SIGNATURE];
const FONT: Font<'static> = Font {
    requested: SYNTHETIC_CJK_FONT,
    rendered: SYNTHETIC_CJK_FONT,
};
const PDF: &[u8] = b"%PDF-1.5\n%%EOF\n";

fn scope(revision: u64) -> Scope {
    Scope {
        tenant_id: 1,
        document: DocumentId {
            account_id: MailboxId::new(2).unwrap(),
            space_id: SpaceId::new(3).unwrap(),
            node_id: NodeId::new(4).unwrap(),
            epoch: Generation(5),
        },
        revision,
    }
}

fn contract(review: &ReviewDocument) -> LayoutDocument {
    // The printable area fits two full-width glyphs per line and three lines per page.
    let section = Section::new(
        PaperSize::Custom {
            width_twips: 1600,
            height_twips: 1800,
        },
        Orientation::Portrait,
    )
    .with_margins(Margins::all(600))
    .with_header_footer_distances(0, 0)
    .with_header_footer_heights(0, 0);
    let mut doc = LayoutDocument::new(section);
    for (index, id) in IDS.iter().enumerate() {
        let text = review.accepted_paragraph_text(index).unwrap();
        let run = LayoutRun::plain(text).with_size_half_points(20);
        doc.append_paragraph(LayoutParagraph::new(vec![run]).with_keep_with_next(*id == CLAUSE));
    }
    doc
}

fn preview(document: &LayoutDocument, scope: Scope) -> Result<Plan, cjk::Error> {
    cjk::plan(
        scope,
        Snapshot {
            scope,
            document,
            paragraph_ids: &IDS,
        },
        None,
    )
}

fn signature(plan: &Plan) -> SignatureBlock {
    let range = plan.paragraph_range(SIGNATURE).unwrap();
    SignatureBlock {
        clause_page: plan.paragraph_range(CLAUSE).unwrap().end,
        first_page: range.start,
        last_page: range.end,
    }
}

fn pinned_source(review: &ReviewDocument) -> (SourceRevision, Vec<u8>) {
    let body = review.to_ooxml_fragments().unwrap().document_xml;
    let xml = format!(
        r#"<w:document xmlns:w="{}">{body}</w:document>"#,
        support::WML
    );
    let docx = support::package_xml(&xml, None);
    let source = SourceRevision {
        version: VersionId::new(2).unwrap(),
        sha256: Digest(Sha256::digest(&docx).into()),
    };
    (source, docx)
}

fn pages(layout: &Layout) -> Vec<Page> {
    layout
        .pages
        .iter()
        .map(|page| {
            let mut hash = Sha256::new();
            for line in &page.lines {
                hash.update(line.x_twips.to_be_bytes());
                hash.update(line.baseline_y_twips.to_be_bytes());
                hash.update(line.width_twips.to_be_bytes());
                hash.update(line.text.as_bytes());
                hash.update([0]);
            }
            Page {
                number: page.index + 1,
                size: page.page_size,
                orientation: page.orientation,
                margins: page.margins,
                layout_sha256: Digest(hash.finalize().into()),
            }
        })
        .collect()
}

#[test]
fn viewer_cjk_font_cannot_earn_a_receipt_after_substitution_is_acknowledged() {
    let review = ReviewDocument::from_paragraphs(["附录。", "签署", "甲方"]).unwrap();
    let (source, docx) = pinned_source(&review);
    let report = evaluate(&review, Access::Editable).unwrap();
    let doc = contract(&review);
    let plan = preview(&doc, scope(2)).unwrap();
    let planned = Pagination {
        pages: &pages(plan.layout()),
        signatures: &[signature(&plan)],
    };
    let face = Font {
        requested: SYNTHETIC_CJK_FONT,
        rendered: "STSong-Light",
    };
    let fonts = [face];
    let gate = preflight(source, &docx, &report, planned, &fonts).unwrap();
    let warnings = [Warning::FontSubstitution(face)];
    assert_eq!(gate.warnings(), warnings);

    let options = PdfExportOptions::default();
    let output = export_layout_pdf(&doc, &options).unwrap();
    assert_eq!(output.exported_pages, [1, 2]);
    assert!(output.used_unicode_font);
    let pdf = String::from_utf8_lossy(&output.bytes);
    assert!(pdf.contains("/Type /FontDescriptor /FontName /STSong-Light "));
    assert!(pdf.contains("/ToUnicode "));
    // This prefix covers /FontFile, /FontFile2 and /FontFile3.
    assert!(!pdf.contains("/FontFile"));
    let capture = doc
        .layout(&options.metrics, &options.layout_config)
        .unwrap();
    assert_eq!(
        plan.verify(scope(2), &IDS, &capture, plan.print_range()),
        Ok(())
    );
    let evidence = PdfEvidence {
        source,
        pdf_sha256: Digest(Sha256::digest(&output.bytes).into()),
        pagination: Pagination {
            pages: &pages(&capture),
            signatures: planned.signatures,
        },
        fonts: &[ExportedFont {
            font: face,
            embedded_bytes: 0,
        }],
    };
    assert_eq!(
        gate.verify_final(&warnings, &evidence, &output.bytes),
        Err(GateError::MissingEmbedding)
    );
}

#[test]
fn tracked_punctuation_reflows_the_signature_and_requires_review_before_export() {
    let keys = ["附录"];
    let mut references = Inventory {
        citations: &keys,
        sources: &keys,
        bibliography: &keys,
        ..Inventory::default()
    }
    .verify()
    .unwrap();
    assert_eq!(
        references.delete(Deletion::Source(keys[0])),
        Err(IntegrityError::ReferencedSource)
    );
    let mut review = ReviewDocument::from_paragraphs([keys[0], "签署", "甲方"]).unwrap();
    let original = preview(&contract(&review), scope(1)).unwrap();
    assert_eq!(original.print_range(), PageRange::single(1));

    let author = Attribution::parse(1, "Reviewer", "2024-06-15T09:00:00Z").unwrap();
    review.track_insertion(0, 2, "。", author).unwrap();
    let report = evaluate(&review, Access::Editable).unwrap();
    let (source, docx) = pinned_source(&review);
    let mut doc = contract(&review);
    let plan = preview(&doc, scope(2)).unwrap();
    let range = PageRange::range(1, 2);
    assert_eq!(plan.print_range(), range);
    let capture = doc
        .layout(&FontMetricsTable::synthetic(), &LayoutConfig::default())
        .unwrap();
    assert_eq!(capture.pages[0].lines_text(), ["附", "录。"]);
    assert_eq!(capture.pages[1].start_cause, PageStartCause::Flow);
    assert_eq!(capture.pages[1].lines_text(), ["签署", "甲方"]);
    assert_eq!(plan.verify(scope(2), &IDS, &capture, range), Ok(()));
    assert_eq!(
        original.verify(scope(2), &IDS, &capture, range),
        Err(cjk::Error::ScopeMismatch)
    );

    let planned = Pagination {
        pages: &pages(plan.layout()),
        signatures: &[signature(&plan)],
    };
    let other = support::package(support::BODY, None);
    assert_eq!(
        preflight(source, &other, &report, planned, &[FONT]).unwrap_err(),
        GateError::SourceMismatch
    );
    let gate = preflight(source, &docx, &report, planned, &[FONT]).unwrap();
    let warnings = [Warning::Review(Blocker::Revision(RevisionKind::Insert), 1)];
    assert_eq!(gate.warnings(), warnings);
    let (_, clause) = capture.paragraph_page_range(1).unwrap();
    let (first, last) = capture.paragraph_page_range(2).unwrap();
    let mut evidence = PdfEvidence {
        source,
        pdf_sha256: Digest(Sha256::digest(PDF).into()),
        pagination: Pagination {
            pages: &pages(&capture),
            signatures: &[SignatureBlock {
                clause_page: clause + 1,
                first_page: first + 1,
                last_page: last + 1,
            }],
        },
        fonts: &[ExportedFont {
            font: FONT,
            embedded_bytes: 1024,
        }],
    };
    assert_eq!(
        gate.verify_final(&[], &evidence, PDF),
        Err(GateError::WarningsNotAcknowledged)
    );
    let receipt = gate.verify_final(&warnings, &evidence, PDF).unwrap();
    assert_eq!(receipt.source, source);
    assert_eq!(receipt.pdf_sha256, evidence.pdf_sha256);
    let unembedded = PdfEvidence {
        fonts: &[ExportedFont {
            font: FONT,
            embedded_bytes: 0,
        }],
        ..evidence
    };
    assert_eq!(
        gate.verify_final(&warnings, &unembedded, PDF),
        Err(GateError::MissingEmbedding)
    );
    assert_eq!(
        gate.verify_final(&warnings, &evidence, b"%PDF-1.5\n/JS\n%%EOF"),
        Err(GateError::PdfAdmission)
    );
    assert_eq!(
        gate.verify_final(&warnings, &evidence, b"%PDF-1.5\n%%EOF"),
        Err(GateError::PdfDigestMismatch)
    );

    // The page count stays the same even if the renderer loses keep-with-next.
    doc.paragraph_mut(1).unwrap().keep_with_next = false;
    let split = preview(&doc, scope(3)).unwrap();
    assert_eq!(split.print_range(), range);
    assert_eq!(
        plan.verify(scope(2), &IDS, split.layout(), range),
        Err(cjk::Error::PageMismatch { physical_page: 1 })
    );
    let split_pages = pages(split.layout());
    evidence.pagination.pages = &split_pages;
    assert_eq!(
        gate.verify_final(&warnings, &evidence, PDF),
        Err(GateError::PaginationMismatch)
    );
    let split_block = [signature(&split)];
    assert_eq!(split_block[0].clause_page, 1);
    assert_eq!(split_block[0].first_page, 2);
    evidence.pagination.signatures = &split_block;
    assert_eq!(
        gate.verify_final(&warnings, &evidence, PDF),
        Err(GateError::OrphanedSignature)
    );
}

#[test]
fn fallback_preview_cannot_verify_or_be_repaired_with_a_manual_break() {
    let review = ReviewDocument::from_paragraphs(["附录。", "签署", "甲方"]).unwrap();
    let mut doc = contract(&review);
    doc.paragraph_mut(2).unwrap().runs[0].style.fonts.east_asia = Some("AbsentCjk".into());
    let plan = preview(&doc, scope(1)).unwrap();
    let missing = plan.layout().missing_fonts().next().unwrap();
    assert_eq!(
        (missing.paragraph_index, missing.family.as_str()),
        (2, "AbsentCjk")
    );
    assert_eq!(
        plan.verify(scope(1), &IDS, plan.layout(), plan.print_range()),
        Err(cjk::Error::MissingFonts)
    );
    doc.paragraph_mut(1).unwrap().page_break_before = true;
    assert_eq!(
        preview(&doc, scope(2)).unwrap_err(),
        cjk::Error::ManualBreak
    );
}

#[test]
fn citation_limit_counts_occurrences_and_key_limit_counts_utf8_bytes() {
    let key = "文".repeat(MAX_KEY_BYTES / 3) + &"x".repeat(MAX_KEY_BYTES % 3);
    assert_eq!(key.len(), MAX_KEY_BYTES);
    let keys = [key.as_str()];
    let citations = vec![key.as_str(); MAX_CITATIONS + 1];
    let input = Inventory {
        citations: &citations[..MAX_CITATIONS],
        sources: &keys,
        bibliography: &keys,
        ..Inventory::default()
    };
    input.verify().unwrap();
    assert_eq!(
        Inventory {
            citations: &citations,
            ..input
        }
        .verify(),
        Err(IntegrityError::CitationLimit)
    );
    let over = format!("{key}x");
    assert_eq!(
        Inventory {
            citations: &[&key, &over],
            ..input
        }
        .verify(),
        Err(IntegrityError::BrokenCitation {
            index: 1,
            problem: CitationProblem::InvalidKey,
        })
    );
}

#[test]
fn source_and_bibliography_limits_apply_independently_to_uncited_entries() {
    let tags: Vec<_> = (0..=MAX_SOURCES).map(|i| format!("来源{i}")).collect();
    let keys: Vec<_> = tags.iter().map(String::as_str).collect();
    let input = Inventory {
        sources: &keys[..MAX_SOURCES],
        bibliography: &keys[..MAX_SOURCES],
        ..Inventory::default()
    };
    input.verify().unwrap();
    assert_eq!(
        Inventory {
            sources: &keys,
            ..input
        }
        .verify(),
        Err(IntegrityError::SourceLimit)
    );
    assert_eq!(
        Inventory {
            bibliography: &keys,
            ..input
        }
        .verify(),
        Err(IntegrityError::SourceLimit)
    );
}

#[test]
fn footnotes_and_endnotes_share_capacity_but_number_independently() {
    let notes: Vec<_> = (0..MAX_NOTE_REFERENCES)
        .map(|i| NoteId {
            kind: if i % 2 == 0 {
                NoteKind::Footnote
            } else {
                NoteKind::Endnote
            },
            id: i32::try_from(MAX_NOTE_REFERENCES - i / 2).unwrap(),
        })
        .collect();
    let mut verified = Inventory {
        references: &notes,
        definitions: &notes,
        ..Inventory::default()
    }
    .verify()
    .unwrap();
    let extra = NoteId {
        kind: NoteKind::Endnote,
        id: i32::MAX,
    };
    assert_eq!(
        verified.insert_pair(0, extra),
        Err(IntegrityError::NoteLimit)
    );
    let assignments = verified.assignments();
    assert_eq!(assignments.len(), MAX_NOTE_REFERENCES);
    assert_eq!((assignments[0].new_id, assignments[1].new_id), (1, 1));
}
