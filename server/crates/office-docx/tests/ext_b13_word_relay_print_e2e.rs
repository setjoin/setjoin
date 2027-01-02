//! B13 (#1161) offline DOCX relay and print preflight. Native Word remains unverified.

mod support;

use std::collections::BTreeMap;

use setjoin_office_docx::ltsc_2024_roundtrip::{
    relay_review_fixture, verify_roundtrip, Error, WORD_BUILD,
};
use setjoin_office_docx::pagination::{
    HeaderFooterBinding, HeaderFooterContent, LayoutDocument, LayoutError, LayoutParagraph,
    LayoutRun, Margins, PageStartCause, Section,
};
use setjoin_office_docx::review::{
    Attribution, CommentAnchor, OoxmlFragments, ReviewDocument, ReviewError, RevisionKind,
};
use setjoin_office_docx::{
    export_document_pdf, export_layout_pdf, export_review_pdf, Document, MarkupOptions,
    PdfExportError, PdfExportOptions, PdfMarkupMode, PdfPageSelection, ReadOnlyReason, SaveError,
};

const DOCUMENT: &str = "word/document.xml";
const COMMENTS: &str = "word/comments.xml";
const EXTENDED: &str = "word/commentsExtended.xml";
type Parts = BTreeMap<String, Vec<u8>>;

fn repack(parts: Parts) -> Vec<u8> {
    support::build_parts(&parts.into_iter().collect::<Vec<_>>())
}

// Only the first body paragraph belongs to the review model. Keep the heading,
// table and section in the package for the full B13 verifier.
fn review(parts: &Parts) -> Result<ReviewDocument, ReviewError> {
    let xml = |part: &str| std::str::from_utf8(&parts[part]).expect("fixture XML");
    let source = xml(DOCUMENT);
    let doc = roxmltree::Document::parse(source).expect("document XML");
    let paragraph = doc
        .descendants()
        .find(|node| node.has_tag_name((support::WML, "p")))
        .expect("review paragraph");
    let body = format!(
        r#"<w:body xmlns:w="{}">{}</w:body>"#,
        support::WML,
        &source[paragraph.range()]
    );
    ReviewDocument::from_ooxml_fragments(&OoxmlFragments::new_with_comments_extended(
        body,
        xml(COMMENTS),
        xml(EXTENDED),
    ))
}

fn handoff(sent: &ReviewDocument) -> Result<ReviewDocument, ReviewError> {
    let fragments = sent.to_ooxml_fragments()?;
    let received = ReviewDocument::from_ooxml_fragments(&fragments)?;
    assert_eq!(&received, sent);
    assert_eq!(received.to_ooxml_fragments()?, fragments);
    Ok(received)
}

#[test]
fn relay_preserves_attribution_and_rebases_the_whole_thread() -> Result<(), ReviewError> {
    let bytes = relay_review_fixture().expect("B13 specimen");
    let original = review(&support::unzip(&bytes))?;
    let mut draft = handoff(&original)?;
    assert_eq!(draft.raw_text(), "Review delivery on MondayFriday");
    assert_eq!(draft.accepted_text(), "Review delivery on Friday");
    assert_eq!(draft.rejected_text(), "Review delivery on Monday");
    assert_eq!(draft.revision_count(), 2);
    for (id, kind, date, range) in [
        (10, RevisionKind::Delete, "2024-10-01T09:00:00Z", 19..25),
        (11, RevisionKind::Insert, "2024-10-01T09:01:00Z", 25..31),
    ] {
        let change = draft.revision(id).expect("tracked day");
        assert_eq!(change.kind(), kind);
        assert_eq!(change.attribution(), &Attribution::parse(id, "Alex", date)?);
        let span = draft.revision_span(id)?;
        assert_eq!(span.start..span.end, range);
    }
    assert_eq!(draft.comment_count(), 2);
    let question = draft.comment(0).expect("question");
    let reply = draft.comment(1).expect("reply");
    assert_eq!(question.body(), "Confirm timing?");
    assert_eq!(
        question.attribution(),
        &Attribution::parse(0, "Sam", "2024-10-01T09:02:00Z")?
    );
    assert_eq!(reply.body(), "Confirmed.");
    assert_eq!(
        reply.attribution(),
        &Attribution::parse(1, "Alex", "2024-10-01T09:03:00Z")?
    );
    assert_eq!(reply.parent_id(), Some(0));
    assert!(!question.is_resolved() && !reply.is_resolved());

    let sam = Attribution::parse(12, "Sam", "2024-10-01T09:04:00Z")?;
    draft.track_insertion(0, 0, "1. ", sam.clone())?;
    draft.resolve_comment(1)?;
    let mut returned = handoff(&draft)?;
    for id in [0, 1] {
        assert!(returned.comment(id).expect("resolved thread").is_resolved());
        assert_eq!(returned.comment_anchor_text(id)?, "delivery");
        assert_eq!(
            returned.comment_anchor(id)?,
            CommentAnchor {
                paragraph: 0,
                start: 10,
                end: 18,
            }
        );
    }
    let alex = original.revision(10).expect("deletion").author();
    assert_eq!(returned.accept_by_author(alex)?.applied(), &[10, 11]);
    let mut pending = handoff(&returned)?;
    assert_eq!(pending.raw_text(), "1. Review delivery on Friday");
    assert_eq!(pending.revision_count(), 1);
    assert_eq!(pending.revision(12).expect("prefix").attribution(), &sam);
    pending.reopen_comment(0)?;
    assert_eq!(pending.reject_by_author(sam.author())?.applied(), &[12]);
    let settled = handoff(&pending)?;
    assert_eq!(settled.raw_text(), original.accepted_text());
    assert_eq!(settled.revision_count(), 0);
    assert!(settled.comments().eq(original.comments()));
    for id in [0, 1] {
        assert_eq!(settled.comment_anchor(id)?, original.comment_anchor(id)?);
        assert_eq!(settled.comment_anchor_text(id)?, "delivery");
    }
    Ok(())
}

#[test]
fn only_an_unchanged_thread_can_reproduce_the_package_proof() -> Result<(), ReviewError> {
    assert_eq!(WORD_BUILD, "16.0.17932");
    let bytes = relay_review_fixture().expect("B13 specimen");
    assert_eq!(bytes, relay_review_fixture().expect("repeat fixture"));
    let proof = verify_roundtrip(&bytes).expect("original proof");
    let mut parts = support::unzip(&bytes);
    let mut returned = review(&parts)?;

    // Even a valid resolution with identical visible text changes the evidence.
    returned.resolve_comment(1)?;
    let resolved = returned.to_ooxml_fragments()?;
    parts.insert(EXTENDED.into(), resolved.comments_extended_xml.into_bytes());
    assert_eq!(review(&parts)?, returned);
    assert_eq!(
        verify_roundtrip(&repack(parts.clone())),
        Err(Error::InvalidPart(EXTENDED))
    );

    returned.reopen_comment(0)?;
    let reopened = returned.to_ooxml_fragments()?;
    parts.insert(EXTENDED.into(), reopened.comments_extended_xml.into_bytes());
    let repacked = repack(parts);
    assert_ne!(repacked, bytes);
    let reopened_proof = verify_roundtrip(&repacked).expect("reopened proof");
    assert_eq!(reopened_proof, proof);
    assert_printed_runs(&page_streams(&String::from_utf8_lossy(
        &reopened_proof.bytes,
    )));
    Ok(())
}

#[test]
fn incomplete_or_changed_returns_cannot_issue_a_print_proof() {
    let bytes = relay_review_fixture().expect("B13 specimen");
    let parts = support::unzip(&bytes);
    assert_eq!(parts.len(), 8);
    let mut missing = parts.clone();
    missing.remove(EXTENDED).expect("thread links");
    assert_eq!(
        verify_roundtrip(&repack(missing)),
        Err(Error::InvalidPart(EXTENDED))
    );
    let mut extra = parts.clone();
    extra.insert("word/header2.xml".into(), parts["word/header1.xml"].clone());
    assert_eq!(verify_roundtrip(&repack(extra)), Err(Error::Package));

    let mutate = |part: &str, before: &str, after: &str| {
        let mut changed = parts.clone();
        let xml = std::str::from_utf8(&parts[part]).expect("fixture XML");
        assert_eq!(xml.matches(before).count(), 1, "{part} {before}");
        changed.insert(part.into(), xml.replace(before, after).into_bytes());
        repack(changed)
    };
    for (before, after) in [(r#"w:id="11""#, r#"w:id="10""#), ("09:01:00Z", "09:01:00")] {
        assert_eq!(
            verify_roundtrip(&mutate(DOCUMENT, before, after)),
            Err(Error::Revisions),
            "{before}"
        );
    }
    // Well-formed changes still invalidate this particular return, including
    // splitting the anchored word into two runs with identical visible text.
    for (part, before, after) in [
        (DOCUMENT, "09:01:00Z", "09:01:01Z"),
        (DOCUMENT, "delivery", "deliv</w:t></w:r><w:r><w:t>ery"),
        (
            DOCUMENT,
            r#"commentRangeEnd w:id="0""#,
            r#"commentRangeEnd w:id="1""#,
        ),
        (COMMENTS, "Confirmed.", "Pending."),
        (EXTENDED, r#" w15:paraIdParent="00000001""#, ""),
        (DOCUMENT, "<w:pageBreakBefore/>", ""),
        (DOCUMENT, r#"w:bottom="1440""#, r#"w:bottom="1441""#),
        (DOCUMENT, "Owner", "Editor"),
        ("word/footer1.xml", "draft", "final"),
        ("word/_rels/document.xml.rels", "header1.xml", "footer1.xml"),
    ] {
        assert_eq!(
            verify_roundtrip(&mutate(part, before, after)),
            Err(Error::InvalidPart(part)),
            "{part} {before}"
        );
    }
}

#[test]
fn clean_proof_excludes_review_metadata_and_refuses_partial_body_export() {
    let bytes = relay_review_fixture().expect("B13 specimen");
    let doc = Document::open(&bytes).expect("read-only package");
    let reasons = doc.read_only_reasons().to_vec();
    assert!(reasons.contains(&ReadOnlyReason::UnsupportedPart(COMMENTS.into())));
    assert_eq!(
        doc.save(),
        Err(SaveError::ReadOnly {
            reasons: reasons.clone()
        })
    );
    assert_eq!(
        export_document_pdf(&doc, &PdfExportOptions::default()),
        Err(PdfExportError::Layout(LayoutError::ReadOnlyDocument {
            reasons
        }))
    );

    let draft = review(&support::unzip(&bytes)).expect("review fragments");
    let options = PdfExportOptions {
        markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::all()),
        ..PdfExportOptions::default()
    };
    let marked = export_review_pdf(&draft, &options).expect("marked paragraph");
    assert_eq!(marked.markup_annotation_count, 4);
    let markup = String::from_utf8_lossy(&marked.bytes);
    for note in [
        "[DEL #10] Monday",
        "[INS #11] Friday",
        "[CMT #0] Confirm timing?",
        "[REPLY #1->#0] Confirmed.",
    ] {
        assert!(markup.contains(&format!("/Contents ({note})")), "{note}");
    }

    let proof = verify_roundtrip(&bytes).expect("clean proof");
    assert_eq!(proof.markup_mode, PdfMarkupMode::CleanCopy);
    assert_eq!(proof.markup_annotation_count, 0);
    let pdf = String::from_utf8_lossy(&proof.bytes);
    for private in [
        "Monday",
        "Confirm timing?",
        "Confirmed.",
        "Sam",
        "2024-10-01",
        "/Annots",
        "/Subtype /Text",
    ] {
        assert!(!pdf.contains(private), "clean proof leaked {private}");
    }
}

// The fixture uses ASCII text and one uncompressed content stream per page.
fn page_streams(pdf: &str) -> Vec<&str> {
    pdf.split("/Type /Page ")
        .skip(1)
        .map(|page| {
            let (dict, stream) = page.split_once("\nstream\n").expect("page stream");
            assert!(dict.contains("/MediaBox [0 0 612.000 792.000]"));
            stream.split_once("\nendstream").expect("stream end").0
        })
        .collect()
}

// Each ASCII run selects its own font before showing text. All four Helvetica
// faces are declared on every page, even when only the regular face is used.
fn printed_runs(stream: &str) -> Vec<(&str, &str)> {
    stream
        .split("BT\n")
        .skip(1)
        .map(|object| {
            let (selection, command) = object.split_once(" Tf\n").expect("font selection");
            let (font, _) = selection.split_once(' ').expect("font and size");
            let (_, literal) = command.split_once(" Tm (").expect("ASCII text");
            let (text, _) = literal.split_once(") Tj\nET").expect("end of text");
            (font, text)
        })
        .collect()
}

fn assert_printed_runs(pages: &[&str]) {
    assert_eq!(pages.len(), 2);
    assert_eq!(
        printed_runs(pages[0]),
        [
            ("/F1", "Relay review"),
            ("/F1", "Review delivery on Friday"),
            ("/F1", "Internal draft")
        ]
    );
    assert_eq!(
        printed_runs(pages[1]),
        [
            ("/F1", "Relay review"),
            ("/F2", "Handoff"),
            ("/F1", "Owner | Day"),
            ("/F1", "Alex | Friday"),
            ("/F1", "Internal draft")
        ]
    );
}

fn relay_layout(bytes: &[u8]) -> Result<LayoutDocument, ReviewError> {
    let story = |text: &str| HeaderFooterBinding::new().with_odd(HeaderFooterContent::text(text));
    let section = Section::letter()
        .with_margins(Margins::all(1440))
        .with_header_footer_distances(720, 720)
        .with_headers(story("Relay review"))
        .with_footers(story("Internal draft"));
    let mut layout = LayoutDocument::new(section);
    layout.append_paragraph(LayoutParagraph::text(
        review(&support::unzip(bytes))?.accepted_text(),
    ));
    let mut heading = LayoutRun::plain("Handoff");
    heading.style.bold = true;
    layout.append_paragraph(LayoutParagraph::new(vec![heading]).with_page_break_before(true));
    layout.append_paragraph(LayoutParagraph::text("Owner | Day"));
    layout.append_paragraph(LayoutParagraph::text("Alex | Friday"));
    Ok(layout)
}

#[test]
fn print_ranges_match_the_proof_and_expire_after_reflow() -> Result<(), PdfExportError> {
    let bytes = relay_review_fixture().expect("B13 specimen");
    let proof = verify_roundtrip(&bytes).expect("two-page proof");
    assert_eq!(proof.total_pages, 2);
    assert_eq!(proof.exported_pages, [1, 2]);
    let pdf = String::from_utf8_lossy(&proof.bytes);
    let pages = page_streams(&pdf);
    assert_printed_runs(&pages);

    let mut layout = relay_layout(&bytes)?;
    let mut options = PdfExportOptions::default();
    let plan = layout.layout(&options.metrics, &options.layout_config)?;
    assert_eq!(plan.page_count(), 2);
    assert_eq!(plan.pages[1].start_cause, PageStartCause::PageBreakBefore);
    assert_eq!(plan.paragraph_page_range(0), Some((0, 0)));
    for index in 1..=3 {
        assert_eq!(plan.paragraph_page_range(index), Some((1, 1)));
    }
    for invalid in ["0", "2-1"] {
        assert!(matches!(
            PdfPageSelection::parse(invalid),
            Err(PdfExportError::InvalidPageRange { .. })
        ));
    }
    for (index, spec) in ["1", "2"].into_iter().enumerate() {
        options.page_selection = PdfPageSelection::parse(spec)?;
        let single = export_layout_pdf(&layout, &options)?;
        assert_eq!(single.total_pages, 2);
        assert_eq!(single.exported_pages, [index + 1]);
        assert_eq!(
            page_streams(&String::from_utf8_lossy(&single.bytes)),
            [pages[index]]
        );
    }
    options.page_selection = PdfPageSelection::parse("2,1-2")?;
    assert_eq!(export_layout_pdf(&layout, &options)?, proof);
    options.page_selection = PdfPageSelection::parse("1-3")?;
    assert!(matches!(
        export_layout_pdf(&layout, &options),
        Err(PdfExportError::InvalidPageRange { .. })
    ));

    layout.paragraph_mut(1).expect("heading").page_break_before = false;
    options.page_selection = PdfPageSelection::parse("2")?;
    assert!(matches!(
        export_layout_pdf(&layout, &options),
        Err(PdfExportError::InvalidPageRange { .. })
    ));
    options.page_selection = PdfPageSelection::All;
    let reflowed = export_layout_pdf(&layout, &options)?;
    assert_eq!(reflowed.total_pages, 1);
    assert_eq!(reflowed.exported_pages, [1]);
    Ok(())
}

// Skip the header and its binary marker before decoding the ASCII fixture.
// Lossy UTF-8 conversion would shift the byte offsets used for the edit.
fn pdf_body(bytes: &[u8]) -> &str {
    let body = bytes.splitn(3, |&b| b == b'\n').nth(2).expect("PDF body");
    assert!(body.is_ascii());
    std::str::from_utf8(body).expect("ASCII fixture")
}

fn split_unique<'a>(text: &'a str, marker: &str) -> (&'a str, &'a str) {
    let (before, after) = text.split_once(marker).expect("missing PDF entry");
    assert!(!after.contains(marker), "duplicate {marker}");
    (before, after)
}

fn reference(dict: &str, key: &str) -> usize {
    let (_, value) = split_unique(dict, key);
    let (id, _) = value.split_once(" 0 R").expect("indirect reference");
    id.parse().expect("object number")
}

#[derive(Debug, PartialEq)]
struct RelayPage<'a> {
    dict: &'a str,
    fonts: &'a str,
    stream: &'a str,
    runs: Vec<(&'a str, &'a str)>,
}

// Follow the flat page tree and each page's own references. Object order and
// numbering can differ between the full proof and an individual page export.
fn relay_pages(bytes: &[u8]) -> Vec<RelayPage<'_>> {
    let body = pdf_body(bytes);
    let (records, _) = body.split_once("xref\n").expect("xref table");
    let mut objects = BTreeMap::new();
    for record in records.split_terminator("\nendobj\n") {
        let (id, object) = record.split_once(" 0 obj\n").expect("PDF object");
        let id = id.parse::<usize>().expect("object number");
        assert!(
            objects.insert(id, object).is_none(),
            "duplicate object {id}"
        );
    }
    let (_, tree) = split_unique(records, "/Type /Pages /Kids [");
    let (kids, count) = tree.split_once("] /Count ").expect("page count");
    assert!(kids.ends_with(" 0 R"));
    let mut pages = Vec::new();
    for kid in kids.split_terminator(" 0 R") {
        let page_id = kid.trim().parse::<usize>().expect("page reference");
        let dict = objects[&page_id];
        assert!(dict.starts_with("<< /Type /Page "));
        assert!(dict.contains("/MediaBox [0 0 612.000 792.000]"));
        let (_, resources) = split_unique(dict, "/Resources << /Font << ");
        let (fonts, _) = resources.split_once(" >> >>").expect("font resources");
        let content = objects[&reference(dict, "/Contents ")];
        let (_, payload) = split_unique(content, "\nstream\n");
        let stream = payload.strip_suffix("\nendstream").expect("stream end");
        let runs = printed_runs(stream)
            .into_iter()
            .map(|(name, text)| {
                let font = objects[&reference(fonts, &format!("{name} "))];
                assert!(font.starts_with("<< /Type /Font "));
                let (_, value) = split_unique(font, "/BaseFont /");
                let (face, _) = value.split_once(' ').expect("font name");
                (text, face)
            })
            .collect();
        pages.push(RelayPage {
            dict,
            fonts,
            stream,
            runs,
        });
    }
    assert!(count.starts_with(&format!("{} >>", pages.len())));
    pages
}

fn misbind_heading(bytes: &[u8], page: &RelayPage<'_>) -> Vec<u8> {
    let regular = reference(page.fonts, "/F1 ").to_string();
    let bold = reference(page.fonts, "/F2 ").to_string();
    assert_ne!(regular, bold);
    assert_eq!(regular.len(), bold.len());

    let body = pdf_body(bytes);
    let (before_page, _) = split_unique(body, page.dict);
    let page_start = bytes.len() - body.len() + before_page.len();
    let (before_id, _) = split_unique(page.dict, "/F2 ");
    let start = page_start + before_id.len() + "/F2 ".len();
    let mut copy = bytes.to_vec();
    let target = &mut copy[start..start + bold.len()];
    assert_eq!(target, bold.as_bytes());
    target.copy_from_slice(regular.as_bytes());
    copy
}

#[test]
fn relay_print_resolves_each_run_to_the_expected_face() -> Result<(), PdfExportError> {
    let bytes = relay_review_fixture().expect("B13 specimen");
    let original = bytes.clone();
    let proof = verify_roundtrip(&bytes).expect("two-page proof");
    let full = proof.bytes.clone();
    assert_eq!(proof.total_pages, 2);
    assert_eq!(proof.exported_pages, [1, 2]);
    let pages = relay_pages(&proof.bytes);
    assert_eq!(pages.len(), 2);
    assert_eq!(
        pages[0].runs,
        [
            ("Relay review", "Helvetica"),
            ("Review delivery on Friday", "Helvetica"),
            ("Internal draft", "Helvetica"),
        ]
    );
    assert_eq!(
        pages[1].runs,
        [
            ("Relay review", "Helvetica"),
            ("Handoff", "Helvetica-Bold"),
            ("Owner | Day", "Helvetica"),
            ("Alex | Friday", "Helvetica"),
            ("Internal draft", "Helvetica"),
        ]
    );

    let layout = relay_layout(&bytes)?;
    let export_page = |spec: &str| -> Result<_, PdfExportError> {
        let options = PdfExportOptions {
            page_selection: PdfPageSelection::parse(spec)?,
            ..PdfExportOptions::default()
        };
        Ok(export_layout_pdf(&layout, &options)?.bytes)
    };
    let singles = [export_page("1")?, export_page("2")?];
    for (index, single) in singles.iter().enumerate() {
        let selected = relay_pages(single);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].runs, pages[index].runs);
    }

    // The old stream and resource-name checks still pass when only the
    // second page's F2 points to the regular face.
    {
        let copy = misbind_heading(&proof.bytes, &pages[1]);
        assert_eq!(copy.len(), full.len());
        assert_eq!(
            pdf_body(&copy).split_once("xref\n").expect("xref").1,
            pdf_body(&full).split_once("xref\n").expect("xref").1
        );
        let changed = relay_pages(&copy);
        assert_eq!(changed.len(), 2);
        let streams = [changed[0].stream, changed[1].stream];
        assert_eq!(streams, [pages[0].stream, pages[1].stream]);
        assert_printed_runs(&streams);
        assert_eq!(changed[0].runs, pages[0].runs);
        let mut expected = pages[1].runs.clone();
        expected[1] = ("Handoff", "Helvetica");
        assert_eq!(changed[1].runs, expected);
    }

    assert_eq!(bytes, original);
    assert_eq!(proof.bytes, full);
    assert_eq!(singles, [export_page("1")?, export_page("2")?]);
    let repeated = verify_roundtrip(&bytes).expect("repeat proof");
    assert_eq!(repeated, proof);
    assert_eq!(relay_pages(&repeated.bytes), pages);
    Ok(())
}
