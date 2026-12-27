//! Deterministic property tests for the untrusted DOCX parser/editor boundary.
//!
//! `proptest` is admitted for parser boundaries by `docs/standards/CODE_QUALITY.md`;
//! this file follows the fixed-seed, `failure_persistence: None` convention.

use std::io::{Cursor, Write};

use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::RngSeed;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::pagination::{
    FontMetricsTable, LayoutConfig, LayoutDocument, LayoutParagraph, LayoutRun, LineSpacing,
    Orientation, PaperSize, Section, SYNTHETIC_CJK_FONT, SYNTHETIC_LATIN_FONT,
};
use crate::{Document, ParagraphFormat, RunDraft, RunStyle};

const WML: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5E71_0713_00B0_0193),
        ..ProptestConfig::default()
    }
}

fn minimal_docx() -> Vec<u8> {
    let content_types =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>";
    let package_rels = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>";
    let document = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><w:document xmlns:w=\"{WML}\"><w:body><w:p><w:r><w:t>base</w:t></w:r></w:p></w:body></w:document>"
    );
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, bytes) in [
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", package_rels.as_bytes()),
            ("word/document.xml", document.as_bytes()),
        ] {
            writer
                .start_file(name, options)
                .expect("start fixture part");
            writer.write_all(bytes).expect("write fixture part");
        }
        writer.finish().expect("finish fixture zip");
    }
    cursor.into_inner()
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn open_never_panics_on_arbitrary_bytes(raw in proptest::collection::vec(any::<u8>(), 0..1024)) {
        let _ = Document::open(&raw);
        let _ = crate::flow::FlowDocument::open(&raw);
        let _ = crate::templates::TemplateDocument::open(&raw);
        let _ = crate::complex_objects::ObjectDocument::open(&raw);
        for prefix in [br"{\rtf1 ".as_slice(), b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", b"PK\x03\x04"] {
            let bytes = [prefix, &raw, b"}"].concat();
            if let Ok(plan) = crate::exchange::plan(&bytes) {
                let (_, output) = plan.execute(crate::exchange::Disposition::PreserveOriginal)?;
                prop_assert!(matches!(output, crate::exchange::Output::Preserved(v) if v == bytes));
            }
        }
    }

    #[test]
    fn mixed_row_layout_and_reopen_agree(
        height in 0..60_000i32,
        span in 0..5usize,
        text in "[a-zA-Z0-9\\n\\t]{1,50}",
        count in 1..10usize,
    ) {
        let row = format!(r#"<w:tr><w:trPr><w:cantSplit/><w:trHeight w:val="{height}"/></w:trPr><w:tc><w:tcPr><w:gridSpan w:val="{span}"/></w:tcPr><w:p/></w:tc></w:tr>"#);
        let xml = format!(r#"<w:document xmlns:w="{WML}"><w:body><w:tbl><w:tblGrid><w:gridCol w:w="1"/><w:gridCol w:w="1"/></w:tblGrid>{}</w:tbl></w:body></w:document>"#,row.repeat(count));
        let parsed = crate::flow::FlowDocument::from_xml(&xml);
        prop_assert_eq!(parsed.is_ok(),span==2);
        if let Ok(mut doc)=parsed {
            doc.set_cell_text(0,0,0,&text).expect("valid cell text");
            let copy=crate::flow::FlowDocument::from_xml(doc.xml()).expect("reopen");
            let layout=|d:&crate::flow::FlowDocument| d.layout(&Section::a4(), &FontMetricsTable::synthetic(), &LayoutConfig::default()).expect("bounded layout");
            prop_assert_eq!(layout(&doc),layout(&copy));
        }
    }

    #[test]
    fn open_never_panics_on_mutated_docx(
        mutations in proptest::collection::vec((any::<Index>(), any::<u8>()), 1..8),
        cut in any::<Index>(),
        truncate in any::<bool>(),
    ) {
        let mut bytes = minimal_docx();
        for (index, byte) in mutations {
            let position = index.index(bytes.len());
            bytes[position] ^= byte;
        }
        if truncate {
            let length = cut.index(bytes.len().saturating_add(1));
            bytes.truncate(length);
        }
        let _ = Document::open(&bytes);
        let _ = crate::exchange::plan(&bytes);
        let _ = crate::templates::TemplateDocument::open(&bytes);
        if let Ok(doc) = crate::complex_objects::ObjectDocument::open(&bytes) {
            prop_assert_eq!(doc.save(), bytes);
        }
    }

    #[test]
    fn accepted_edits_roundtrip_through_saved_copy(text in "[\\PC\\n\\t]{0,80}") {
        let original = minimal_docx();
        let untouched = original.clone();
        let mut document = Document::open(&original).expect("minimal package opens editable");
        prop_assert!(document.is_editable());
        document
            .set_paragraph_text(0, &text)
            .expect("generated text is valid XML text");
        let saved = document.save().expect("edited copy saves");
        prop_assert_eq!(&original, &untouched);
        let reopened = Document::open(&saved).expect("saved copy reopens");
        prop_assert!(reopened.is_editable());
        let paragraphs = reopened.paragraphs().expect("editable model");
        prop_assert_eq!(paragraphs.len(), 1);
        prop_assert_eq!(paragraphs[0].text(), text);
        prop_assert!(!reopened.is_modified());
    }

    #[test]
    fn inserted_and_deleted_paragraphs_roundtrip_through_a_saved_copy(
        before in "[\\PC\\n\\t]{0,40}",
        after in "[\\PC\\n\\t]{0,40}",
    ) {
        let original = minimal_docx();
        let untouched = original.clone();
        let mut document = Document::open(&original).expect("minimal package opens editable");
        document
            .insert_paragraph(0, &[RunDraft::plain(&before)], &ParagraphFormat::default())
            .expect("insert leading paragraph");
        document
            .insert_paragraph(2, &[RunDraft::plain(&after)], &ParagraphFormat::default())
            .expect("insert trailing paragraph");
        document
            .delete_paragraph(1)
            .expect("delete the original paragraph");
        let saved = document.save().expect("structurally edited copy saves");
        prop_assert_eq!(&original, &untouched);
        let reopened = Document::open(&saved).expect("saved copy reopens");
        prop_assert!(reopened.is_editable());
        let paragraphs = reopened.paragraphs().expect("editable model");
        prop_assert_eq!(paragraphs.len(), 2);
        prop_assert_eq!(&paragraphs[0].text(), &before);
        prop_assert_eq!(&paragraphs[1].text(), &after);
        prop_assert!(!reopened.is_modified());
    }

    #[test]
    fn set_paragraph_runs_roundtrips_mixed_text_and_explicit_style(
        first in "[\\PC\\n\\t]{0,40}",
        second in "[\\PC\\n\\t]{0,40}",
    ) {
        let original = minimal_docx();
        let untouched = original.clone();
        let mut document = Document::open(&original).expect("minimal package opens editable");
        let styled = RunStyle {
            bold: true,
            italic: true,
            underline: true,
            strike: true,
            color: Some("1F3864".to_string()),
            size_half_points: Some(24),
            ..RunStyle::default()
        };
        document
            .set_paragraph_runs(
                0,
                &[RunDraft::keep(&first, 0), RunDraft::styled(&second, styled.clone())],
            )
            .expect("mixed paragraph rewrite");
        document
            .insert_run(0, 0, &RunDraft::plain("lead:"))
            .expect("insert a leading run");
        let saved = document.save().expect("mixed-run copy saves");
        prop_assert_eq!(&original, &untouched);
        let reopened = Document::open(&saved).expect("saved copy reopens");
        prop_assert!(reopened.is_editable());
        let paragraphs = reopened.paragraphs().expect("editable model");
        prop_assert_eq!(paragraphs.len(), 1);
        prop_assert_eq!(paragraphs[0].runs().len(), 3);
        prop_assert_eq!(&paragraphs[0].runs()[0].text(), "lead:");
        prop_assert_eq!(&paragraphs[0].runs()[1].text(), &first);
        prop_assert_eq!(&paragraphs[0].runs()[2].text(), &second);
        prop_assert_eq!(paragraphs[0].runs()[2].style(), &styled);
        prop_assert_eq!(&paragraphs[0].text(), &format!("lead:{first}{second}"));
        prop_assert!(!reopened.is_modified());
    }

    #[test]
    fn pagination_is_deterministic_and_well_formed_for_mixed_contracts(
        texts in proptest::collection::vec("[\\PC\\n\\t]{0,50}", 0..4),
        page_options in (any::<bool>(), any::<bool>(), any::<bool>()),
        paragraph_flags in proptest::collection::vec(
            (any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>()),
            4,
        ),
        spacing in proptest::collection::vec((0..200i32, 0..200i32), 4),
        indents in proptest::collection::vec((0..300i32, -100..300i32), 4),
        line_spacing_percent in proptest::collection::vec(100..220u32, 4),
    ) {
        let (landscape, use_letter, missing_font) = page_options;
        let metrics = FontMetricsTable::synthetic();
        let config = LayoutConfig::default();
        let paper = if use_letter { PaperSize::Letter } else { PaperSize::A4 };
        let orientation = if landscape { Orientation::Landscape } else { Orientation::Portrait };
        let section = Section::new(paper, orientation)
            .with_margins(crate::pagination::Margins::new(720, 900, 720, 1080))
            .with_header_footer_heights(360, 360)
            .with_header_footer_distances(360, 360);
        let mut document = LayoutDocument::new(section);
        for (index, text) in texts.iter().enumerate() {
            let latin = if missing_font { "MissingLatin" } else { SYNTHETIC_LATIN_FONT };
            let east_asian = if missing_font { "MissingCjk" } else { SYNTHETIC_CJK_FONT };
            let run = LayoutRun::plain(text)
                .with_latin_font(latin)
                .with_east_asian_font(east_asian)
                .with_size_half_points(21);
            let (keep_with_next, keep_lines, widow_control, page_break_before) =
                paragraph_flags[index.min(3)];
            let (spacing_before, spacing_after) = spacing[index.min(3)];
            let (indent_left, indent_first) = indents[index.min(3)];
            let paragraph = LayoutParagraph::new(vec![run])
                .with_spacing(spacing_before, spacing_after)
                .with_indents(indent_left, 0, indent_first)
                .with_line_spacing(LineSpacing::Percent(line_spacing_percent[index.min(3)]))
                .with_keep_with_next(keep_with_next)
                .with_keep_lines_together(keep_lines)
                .with_widow_orphan_control(widow_control)
                .with_page_break_before(page_break_before);
            document.append_paragraph(paragraph);
        }
        let first = document.layout(&metrics, &config).expect("generated layout is valid");
        let second = document.layout(&metrics, &config).expect("generated layout repeats");
        prop_assert_eq!(&first, &second);
        prop_assert!(!first.pages.is_empty());
        prop_assert_eq!(first.paragraphs.len(), document.paragraphs().len());
        let mut counted_lines = vec![0usize; document.paragraphs().len()];
        for (page_index, page) in first.pages.iter().enumerate() {
            prop_assert_eq!(page.index, page_index);
            prop_assert_eq!(page.section_index, 0);
            for line in &page.lines {
                prop_assert_eq!(line.page_index, page_index);
                prop_assert!(line.paragraph_index < counted_lines.len());
                counted_lines[line.paragraph_index] += 1;
            }
        }
        for (paragraph_index, placement) in first.paragraphs.iter().enumerate() {
            prop_assert_eq!(placement.paragraph_index, paragraph_index);
            prop_assert_eq!(placement.line_count, counted_lines[paragraph_index]);
            prop_assert!(placement.first_page_index <= placement.last_page_index);
        }
        let any_glyph = texts
            .iter()
            .any(|text| text.chars().any(|character| character != '\n'));
        prop_assert_eq!(first.has_missing_fonts(), missing_font && any_glyph);
    }

    #[test]
    fn paragraph_insert_and_delete_reflow_back_to_the_same_layout(
        texts in proptest::collection::vec("[\\PC\\n\\t]{0,40}", 0..4),
        inserted in "[\\PC\\n\\t]{0,40}",
        cut in any::<Index>(),
    ) {
        let metrics = FontMetricsTable::synthetic();
        let config = LayoutConfig::default();
        let section = Section::new(PaperSize::A4, Orientation::Portrait)
            .with_margins(crate::pagination::Margins::all(1440));
        let mut document = LayoutDocument::new(section);
        for text in &texts {
            document.append_paragraph(LayoutParagraph::new(vec![LayoutRun::plain(text)
                .with_size_half_points(21)]));
        }
        let initial = document.layout(&metrics, &config).expect("initial layout");
        let position = cut.index(texts.len().saturating_add(1));
        document
            .insert_paragraph(position, LayoutParagraph::new(vec![LayoutRun::plain(&inserted)
                .with_size_half_points(21)]))
            .expect("insert generated paragraph");
        let after_insert = document.layout(&metrics, &config).expect("layout after insert");
        prop_assert_eq!(
            after_insert.paragraphs.len(),
            document.paragraphs().len()
        );
        prop_assert_eq!(&after_insert, &document.layout(&metrics, &config).expect("repeat insert layout"));
        let removed = document
            .delete_paragraph(position)
            .expect("delete inserted paragraph");
        prop_assert_eq!(&removed.runs[0].text, &inserted);
        let after_delete = document.layout(&metrics, &config).expect("layout after delete");
        prop_assert_eq!(&after_delete, &initial);
    }

    #[test]
    fn arithmetic_never_panics_for_large_font_sizes_or_page_numbers(
        text in "[\\PC\\n\\t]{0,30}",
        size in any::<u32>(),
        start in any::<u32>(),
    ) {
        let metrics = FontMetricsTable::synthetic();
        let config = LayoutConfig::default();
        let section = Section::a4()
            .with_page_numbering(crate::pagination::PageNumbering::start_at(start));
        let mut document = LayoutDocument::new(section);
        let mut run = LayoutRun::plain(text).with_size_half_points(size);
        if size == 0 {
            run = run.with_size_half_points(1);
        }
        document.append_paragraph(LayoutParagraph::new(vec![run]));
        let _ = document.layout(&metrics, &config);
    }
}
