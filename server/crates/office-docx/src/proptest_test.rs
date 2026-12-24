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
}
