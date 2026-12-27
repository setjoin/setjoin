use super::*;
use setjoin_contracts::ids::{Generation, MailboxId, NodeId, SpaceId};
use setjoin_office_docx::pagination::{
    FontSlot, HeaderFooterBinding, HeaderFooterContent, LayoutParagraph, Margins, Orientation,
    PageField, PageNumbering, PaperSize, BUILTIN_FALLBACK_LABEL,
};

const TERMS: ParagraphId = ParagraphId(1);
const SIGNATURE: ParagraphId = ParagraphId(2);
const INSERTED: ParagraphId = ParagraphId(3);

fn scope(revision: u64) -> Scope {
    Scope {
        tenant_id: 7,
        document: DocumentId {
            account_id: MailboxId::new(10).unwrap(),
            space_id: SpaceId::new(20).unwrap(),
            node_id: NodeId::new(30).unwrap(),
            epoch: Generation(4),
        },
        revision,
    }
}

// A 400 × 600 twip body fits two full-width glyphs per line and three
// natural lines at 10 pt. The surrounding margins hold the page fields.
fn section() -> Section {
    Section::new(
        PaperSize::Custom {
            width_twips: 600,
            height_twips: 800,
        },
        Orientation::Portrait,
    )
    .with_margins(Margins::all(100))
    .with_header_footer_distances(0, 0)
    .with_header_footer_heights(100, 100)
    .with_footers(HeaderFooterBinding::new().with_odd(HeaderFooterContent::page_of_total()))
}

fn body(text: &str) -> LayoutParagraph {
    LayoutParagraph::new(vec![LayoutRun::plain(text).with_size_half_points(20)])
}

fn contract(paragraph: LayoutParagraph) -> LayoutDocument {
    let mut document = LayoutDocument::new(section());
    document.append_paragraph(paragraph);
    document
}

fn preview(document: &LayoutDocument, ids: &[ParagraphId], revision: u64) -> Plan {
    plan(
        scope(revision),
        Snapshot {
            scope: scope(revision),
            document,
            paragraph_ids: ids,
        },
        None,
    )
    .unwrap()
}

#[test]
fn edits_move_the_same_signature_and_recompute_totals() {
    let mut doc = contract(body("条款甲乙"));
    doc.append_paragraph(body("End"));
    let ids = [TERMS, SIGNATURE];
    let original = preview(&doc, &ids, 1);
    assert_eq!(original.print_range(), PageRange::single(1));
    assert_eq!(
        original.paragraph_range(SIGNATURE),
        Some(PageRange::single(1))
    );

    doc.insert_paragraph(1, body("AB中")).unwrap();
    let edited = preview(&doc, &[TERMS, INSERTED, SIGNATURE], 2);
    assert_eq!(edited.print_range(), PageRange::range(1, 2));
    assert_eq!(
        edited.paragraph_range(SIGNATURE),
        Some(PageRange::single(2))
    );
    let last = edited.layout().pages.last().unwrap();
    assert_eq!(last.start_cause, PageStartCause::Flow);
    assert_eq!(last.footer.as_ref().unwrap().text, "2 / 2");

    doc.delete_paragraph(1).unwrap();
    let restored = preview(&doc, &ids, 3);
    assert_eq!(restored.layout(), original.layout());
    assert_eq!(restored.paragraph_range(INSERTED), None);
    *doc.paragraph_mut(0).unwrap() =
        LayoutParagraph::new(vec![LayoutRun::plain("条款甲乙").with_size_half_points(30)]);
    let enlarged = preview(&doc, &ids, 4);
    assert_eq!(
        enlarged.paragraph_range(TERMS),
        Some(PageRange::range(1, 2))
    );
    assert_eq!(
        enlarged.paragraph_range(SIGNATURE),
        Some(PageRange::single(3))
    );
}

#[test]
fn mixed_advances_line_spacing_and_kinsoku_are_part_of_the_capture() {
    let doc =
        contract(body("AB中\n中文。\n甲（乙").with_line_spacing(LineSpacing::one_and_a_half()));
    let model = preview(&doc, &[TERMS], 1);
    let layout = model.layout();
    let lines = layout.lines_for_paragraph(0);
    assert_eq!(
        lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>(),
        ["AB中", "中", "文。", "甲", "（乙"]
    );
    let first = lines.first().unwrap();
    // CJK ascent 176 plus Latin descent 40, scaled to 150% line spacing.
    assert_eq!(
        (
            first.width_twips,
            first.height_twips,
            first.baseline_y_twips
        ),
        (400, 324, 276)
    );
    let mut capture = layout.clone();
    capture
        .pages
        .first_mut()
        .unwrap()
        .lines
        .first_mut()
        .unwrap()
        .width_twips = 399;
    assert_eq!(
        model.verify(scope(1), &[TERMS], &capture, model.print_range()),
        Err(Error::PageMismatch { physical_page: 1 })
    );
}

#[test]
fn widow_control_moves_a_line_and_rejects_the_unprotected_split() {
    let mut doc = contract(body("甲乙丙丁戊己庚辛"));
    let model = preview(&doc, &[TERMS], 1);
    let counts = |plan: &Plan| {
        plan.layout()
            .pages
            .iter()
            .map(|p| p.lines.len())
            .collect::<Vec<_>>()
    };
    assert_eq!(counts(&model), [2, 2]);
    doc.paragraph_mut(0).unwrap().widow_orphan_control = false;
    let unprotected = preview(&doc, &[TERMS], 2);
    assert_eq!(counts(&unprotected), [3, 1]);
    assert_eq!(
        model.verify(
            scope(1),
            &[TERMS],
            unprotected.layout(),
            model.print_range()
        ),
        Err(Error::PageMismatch { physical_page: 1 })
    );
}

#[test]
fn physical_range_preserves_restarted_numbers_and_full_document_fields() {
    let mut doc = contract(body("条款"));
    let landscape = section()
        .with_orientation(Orientation::Landscape)
        .with_margins(Margins::all(50))
        .with_page_numbering(PageNumbering::start_at(1))
        .with_different_first_page(true)
        .with_headers(
            HeaderFooterBinding::new()
                .with_first(HeaderFooterContent::text("附件"))
                .with_odd(
                    HeaderFooterContent::text("Annex ").with_field(PageField::SectionPageNumber),
                ),
        );
    doc.push_section(landscape);
    doc.append_paragraph(body("A\nB\nC\nD"));
    let ids = [TERMS, SIGNATURE];
    let selected = PageRange::single(2);
    let model = plan(
        scope(1),
        Snapshot {
            scope: scope(1),
            document: &doc,
            paragraph_ids: &ids,
        },
        Some(selected),
    )
    .unwrap();
    let layout = model.layout();
    assert_eq!(model.print_range(), selected);
    assert_eq!(layout.page_count(), 3);
    let second = layout.pages.get(1).unwrap();
    assert_eq!(second.start_cause, PageStartCause::SectionBreak);
    assert_eq!(second.displayed_number, 1);
    assert_eq!(second.orientation, Orientation::Landscape);
    assert_eq!(
        (second.body_rect.width_twips, second.body_rect.height_twips),
        (700, 400)
    );
    assert_eq!(second.header.as_ref().unwrap().text, "附件");
    assert!(second.footer.is_none());
    let last = layout.pages.last().unwrap();
    assert_eq!(last.header.as_ref().unwrap().text, "Annex 2");
    assert_eq!(last.footer.as_ref().unwrap().text, "2 / 3");
    assert_eq!(model.verify(scope(1), &ids, layout, selected), Ok(()));
    assert_eq!(
        model.verify(scope(1), &ids, layout, PageRange::single(1)),
        Err(Error::InvalidPrintRange)
    );
    let mut capture = layout.clone();
    capture.pages.last_mut().unwrap().footer = None;
    assert_eq!(
        model.verify(scope(1), &ids, &capture, selected),
        Err(Error::PageMismatch { physical_page: 3 })
    );
    doc.sections_mut().last_mut().unwrap().page_numbering = PageNumbering::continue_previous();
    let continued = preview(&doc, &ids, 2);
    assert_eq!(continued.layout().pages.last().unwrap().displayed_number, 3);
}

#[test]
fn missing_font_reflows_with_warning_and_cannot_pass_fixed_font_verification() {
    let mut doc = contract(body("合同甲乙丙丁戊己"));
    let reference = preview(&doc, &[TERMS], 1);
    let run = doc.paragraph_mut(0).unwrap().runs.first_mut().unwrap();
    run.style.fonts.east_asia = Some("AbsentCjk".into());
    let model = preview(&doc, &[TERMS], 2);
    let layout = model.layout();
    assert_eq!(layout.pages, reference.layout().pages);
    assert_eq!(layout.diagnostics.len(), 1);
    let warning = layout.missing_fonts().next().unwrap();
    assert_eq!((warning.paragraph_index, warning.run_index), (0, 0));
    assert_eq!(warning.slot, FontSlot::EastAsia);
    assert_eq!(warning.family, "AbsentCjk");
    assert_eq!(warning.fallback, BUILTIN_FALLBACK_LABEL);
    assert_eq!(
        model.verify(scope(2), &[TERMS], layout, model.print_range()),
        Err(Error::MissingFonts)
    );
    assert_eq!(
        model.verify(scope(2), &[TERMS], reference.layout(), model.print_range()),
        Err(Error::FontDiagnostics)
    );
    let mut manual = layout.clone();
    manual.pages.last_mut().unwrap().start_cause = PageStartCause::PageBreakBefore;
    assert_eq!(
        model.verify(scope(2), &[TERMS], &manual, model.print_range()),
        Err(Error::ManualBreak)
    );
}

#[test]
fn rejects_foreign_or_stale_snapshots_and_misbound_captures() {
    let mut doc = contract(body("甲"));
    doc.append_paragraph(body("乙"));
    let ids = [TERMS, SIGNATURE];
    let active = scope(1);
    let model = preview(&doc, &ids, 1);
    let mut other_node = active;
    other_node.document.node_id = NodeId::new(31).unwrap();
    let mut other_epoch = active;
    other_epoch.document.epoch = Generation(5);
    for invalid in [
        scope(0),
        Scope {
            tenant_id: 0,
            ..active
        },
    ] {
        let source = Snapshot {
            scope: invalid,
            document: &doc,
            paragraph_ids: &ids,
        };
        assert_eq!(
            plan(invalid, source, None).unwrap_err(),
            Error::ScopeMismatch
        );
    }
    for foreign in [
        Scope {
            tenant_id: 8,
            ..active
        },
        other_node,
        other_epoch,
        scope(2),
    ] {
        let source = Snapshot {
            scope: foreign,
            document: &doc,
            paragraph_ids: &ids,
        };
        assert_eq!(
            plan(active, source, None).unwrap_err(),
            Error::ScopeMismatch
        );
        assert_eq!(
            model.verify(foreign, &ids, model.layout(), model.print_range()),
            Err(Error::ScopeMismatch)
        );
    }
    let invalid_ids: [&[ParagraphId]; 3] = [&[TERMS], &[TERMS, TERMS], &[TERMS, ParagraphId(0)]];
    for invalid in invalid_ids {
        let source = Snapshot {
            scope: active,
            document: &doc,
            paragraph_ids: invalid,
        };
        assert_eq!(
            plan(active, source, None).unwrap_err(),
            Error::InvalidParagraphIds
        );
    }
    assert_eq!(
        model.verify(
            active,
            &[SIGNATURE, TERMS],
            model.layout(),
            model.print_range()
        ),
        Err(Error::InvalidParagraphIds)
    );
    let mut capture = model.layout().clone();
    capture.paragraphs.first_mut().unwrap().last_page_index = usize::MAX;
    assert_eq!(
        model.verify(active, &ids, &capture, model.print_range()),
        Err(Error::ParagraphPlacement)
    );
    capture.pages.clear();
    assert_eq!(
        model.verify(active, &ids, &capture, model.print_range()),
        Err(Error::PageCount)
    );
}

fn single(doc: &LayoutDocument, range: Option<PageRange>) -> Result<Plan, Error> {
    plan(
        scope(1),
        Snapshot {
            scope: scope(1),
            document: doc,
            paragraph_ids: &[TERMS],
        },
        range,
    )
}

#[test]
fn rejects_manual_breaks_invalid_geometry_and_stale_print_ranges() {
    for paragraph in [body("甲").with_page_break_before(true), body("A\u{c}B")] {
        assert_eq!(
            single(&contract(paragraph), None).unwrap_err(),
            Error::ManualBreak
        );
    }
    let mut doc = contract(body("甲"));
    for range in [
        PageRange::single(0),
        PageRange::range(2, 1),
        PageRange::range(1, usize::MAX),
    ] {
        assert_eq!(
            single(&doc, Some(range)).unwrap_err(),
            Error::InvalidPrintRange
        );
    }
    doc.sections_mut().first_mut().unwrap().margins = Margins::all(300);
    assert!(matches!(
        single(&doc, None),
        Err(Error::Layout(LayoutError::InvalidSection { .. }))
    ));
    let invalid = contract(LayoutParagraph::new(vec![
        LayoutRun::plain("甲").with_size_half_points(0)
    ]));
    assert_eq!(single(&invalid, None).unwrap_err(), Error::InvalidFormat);
    assert_eq!(
        single(&contract(body("A\0B")), None).unwrap_err(),
        Error::InvalidText
    );
}

#[test]
fn bounds_runs_text_templates_and_expanded_pages() {
    let runs = vec![LayoutRun::plain(""); MAX_RUNS + 1];
    let too_many = contract(LayoutParagraph::new(runs));
    assert_eq!(single(&too_many, None).unwrap_err(), Error::Limit);
    let text = "a".repeat(MAX_PARAGRAPH_BYTES);
    assert!(single(&contract(body(&text)), None).is_ok());
    let split = LayoutParagraph::new(vec![LayoutRun::plain(text), LayoutRun::plain("字")]);
    assert_eq!(single(&contract(split), None).unwrap_err(), Error::Limit);
    let mut doc = contract(body("甲"));
    // Even an unused variant is subject to the rendered byte budget.
    doc.sections_mut().first_mut().unwrap().headers.even = Some(
        HeaderFooterContent::text("a".repeat(MAX_TEMPLATE_BYTES)).with_field(PageField::PageNumber),
    );
    assert_eq!(single(&doc, None).unwrap_err(), Error::Limit);
    let expanded =
        contract(body(&"\n".repeat(MAX_PAGES)).with_line_spacing(LineSpacing::exactly_twips(600)));
    assert_eq!(single(&expanded, None).unwrap_err(), Error::Limit);
}

#[test]
fn charges_total_body_bytes_and_unused_font_metadata_before_layout() {
    let mut doc = contract(body("x"));
    let mut ids = vec![TERMS];
    for id in 2..=17 {
        doc.append_paragraph(body(&"a".repeat(MAX_PARAGRAPH_BYTES)));
        ids.push(ParagraphId(id));
    }
    let source = Snapshot {
        scope: scope(1),
        document: &doc,
        paragraph_ids: &ids,
    };
    assert_eq!(plan(scope(1), source, None).unwrap_err(), Error::Limit);

    let mut run = LayoutRun::plain("Latin");
    run.style.fonts.east_asia = Some("字".repeat(MAX_METADATA_BYTES));
    let doc = contract(LayoutParagraph::new(vec![run]));
    assert_eq!(single(&doc, None).unwrap_err(), Error::Limit);
}
