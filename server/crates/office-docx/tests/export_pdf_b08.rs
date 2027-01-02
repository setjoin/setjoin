//! B08 integration tests (#1072): Clean Copy vs With Markup PDF export,
//! zero-byte privacy isolation, page range validation, retry immutability,
//! PDF 1.5 structural/xref validity, selectable ASCII + CJK/Unicode `/ToUnicode`,
//! multi-section pagination fidelity, and safe hyperlink annotation escaping.

mod support;

use std::collections::BTreeSet;
use std::io::Read;

use flate2::read::ZlibDecoder;
use setjoin_office_docx::pagination::{
    FontMetricsTable, HeaderFooterBinding, HeaderFooterContent, LayoutDocument, LayoutError,
    LayoutParagraph, LayoutRun, Margins, Orientation, PageNumbering, PaperSize, Section,
};
use setjoin_office_docx::review::{Attribution, ReviewDocument};
use setjoin_office_docx::{
    export_document_pdf, export_layout_pdf, export_review_pdf, CommentFilter, Document,
    MarkupOptions, PageRange, PdfExportError, PdfExportOptions, PdfHyperlink, PdfMarkupMode,
    PdfPageSelection,
};

struct ParsedPdf {
    objects: Vec<(usize, Vec<u8>)>,
    xref_offsets: Vec<usize>,
    root_id: usize,
    info_id: usize,
    size: usize,
}

impl ParsedPdf {
    fn all_searchable_text(&self) -> String {
        let mut combined = String::new();
        for (_, body) in &self.objects {
            let decoded_stream = extract_and_maybe_decompress_stream(body);
            let source = decoded_stream.as_deref().unwrap_or(body.as_slice());
            combined.push_str(&String::from_utf8_lossy(source));
            combined.push('\n');
        }
        combined
    }

    fn decoded_hex_utf16_strings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (_, body) in &self.objects {
            let decoded_stream = extract_and_maybe_decompress_stream(body);
            let source = decoded_stream.as_deref().unwrap_or(body.as_slice());
            let s = String::from_utf8_lossy(source);
            let mut rest = s.as_ref();
            while let Some(start) = rest.find('<') {
                let after = &rest[start + 1..];
                if let Some(stripped) = after.strip_prefix('<') {
                    rest = stripped;
                    continue;
                }
                let Some(end) = after.find('>') else {
                    break;
                };
                let hex = &after[..end];
                if !hex.is_empty()
                    && hex.len() % 4 == 0
                    && hex.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    let hex_body = hex.strip_prefix("FEFF").unwrap_or(hex);
                    let units: Vec<u16> = hex_body
                        .as_bytes()
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .filter_map(|c| {
                            std::str::from_utf8(c)
                                .ok()
                                .and_then(|h| u16::from_str_radix(h, 16).ok())
                        })
                        .collect();
                    let decoded = String::from_utf16_lossy(&units);
                    out.push(decoded);
                }
                rest = &after[end + 1..];
            }
        }
        out
    }

    fn object_body(&self, id: usize) -> &[u8] {
        self.objects
            .iter()
            .find(|(num, _)| *num == id)
            .map(|(_, body)| body.as_slice())
            .expect("object exists")
    }
}

fn extract_and_maybe_decompress_stream(object_body: &[u8]) -> Option<Vec<u8>> {
    let text = String::from_utf8_lossy(object_body);
    let marker = "stream\n";
    let start = text.find(marker)? + marker.len();
    let end = text[start..].find("\nendstream")? + start;
    let payload = &object_body[start..end];
    if text[..start].contains("/FlateDecode") {
        let mut decoder = ZlibDecoder::new(payload);
        let mut out = Vec::new();
        decoder.read_to_end(&mut out).expect("valid zlib stream");
        Some(out)
    } else {
        Some(payload.to_vec())
    }
}

fn parse_and_validate_pdf(bytes: &[u8]) -> ParsedPdf {
    assert!(bytes.starts_with(b"%PDF-1.5\n"), "missing PDF 1.5 header");
    assert!(bytes.ends_with(b"%%EOF\n"), "missing EOF marker");

    let text = String::from_utf8_lossy(bytes);
    let startxref_pos = text.rfind("startxref\n").expect("startxref present");
    let after_startxref = &text[startxref_pos + "startxref\n".len()..];
    let xref_offset: usize = after_startxref
        .lines()
        .next()
        .expect("xref offset line")
        .trim()
        .parse()
        .expect("valid xref offset integer");
    assert!(
        bytes[xref_offset..].starts_with(b"xref\n"),
        "startxref points to xref table"
    );

    let xref_section = String::from_utf8_lossy(&bytes[xref_offset..]);
    let mut lines = xref_section.lines();
    assert_eq!(lines.next(), Some("xref"));
    let header_parts: Vec<&str> = lines
        .next()
        .expect("xref range")
        .split_whitespace()
        .collect();
    assert_eq!(header_parts.len(), 2);
    assert_eq!(header_parts[0], "0");
    let count: usize = header_parts[1].parse().expect("xref count");
    let mut xref_offsets = Vec::with_capacity(count);
    for idx in 0..count {
        let entry = lines.next().expect("xref entry");
        let parts: Vec<&str> = entry.split_whitespace().collect();
        assert_eq!(parts.len(), 3, "malformed xref entry {entry:?}");
        let offset: usize = parts[0].parse().expect("valid byte offset");
        if idx == 0 {
            assert_eq!(parts[2], "f");
        } else {
            assert_eq!(parts[2], "n");
            let expected_head = format!("{idx} 0 obj\n");
            assert!(
                bytes[offset..].starts_with(expected_head.as_bytes()),
                "xref entry {idx} at {offset} does not point to {expected_head:?}"
            );
        }
        xref_offsets.push(offset);
    }

    assert_eq!(lines.next(), Some("trailer"));
    let trailer_line = lines.next().expect("trailer dict");
    let size = extract_ref_num(trailer_line, "/Size ");
    let root_id = extract_ref_num(trailer_line, "/Root ");
    let info_id = extract_ref_num(trailer_line, "/Info ");
    assert_eq!(size, count);

    let mut objects = Vec::with_capacity(count - 1);
    for (idx, &offset) in xref_offsets.iter().enumerate().take(count).skip(1) {
        let head = format!("{idx} 0 obj\n");
        let body_start = offset + head.len();
        let tail_rel = find_subslice(&bytes[body_start..], b"\nendobj\n").expect("balanced endobj");
        let body = bytes[body_start..body_start + tail_rel].to_vec();
        // Verify stream /Length matches payload length if this is a stream object.
        if let Some(stream_pos) = find_subslice(&body, b"stream\n") {
            let dict = String::from_utf8_lossy(&body[..stream_pos]);
            let length = extract_ref_num(&dict, "/Length ");
            let payload_start = stream_pos + "stream\n".len();
            let payload_end = find_subslice(&body[payload_start..], b"\nendstream")
                .expect("balanced endstream")
                + payload_start;
            assert_eq!(
                payload_end - payload_start,
                length,
                "object {idx} stream /Length mismatch"
            );
        }
        objects.push((idx, body));
    }

    // Verify Root -> Pages -> Kids -> Page basics.
    let root = String::from_utf8_lossy(
        objects
            .iter()
            .find(|(id, _)| *id == root_id)
            .map(|(_, b)| b.as_slice())
            .expect("Root object"),
    );
    assert!(root.contains("/Type /Catalog"));
    assert!(root.contains("/Pages 2 0 R"));

    let pages = String::from_utf8_lossy(
        objects
            .iter()
            .find(|(id, _)| *id == 2)
            .map(|(_, b)| b.as_slice())
            .expect("Pages object"),
    );
    assert!(pages.contains("/Type /Pages"));
    assert!(pages.contains("/Kids ["));
    assert!(pages.contains("/Count "));

    ParsedPdf {
        objects,
        xref_offsets,
        root_id,
        info_id,
        size,
    }
}

fn extract_ref_num(text: &str, key: &str) -> usize {
    let pos = text.find(key).expect("key present") + key.len();
    let num_str: String = text[pos..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    num_str.parse().expect("numeric value")
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn attr(id: u32, author: &str, ts: &str) -> Attribution {
    Attribution::parse(id, author, ts).expect("valid attribution")
}

fn build_rich_review_document() -> (ReviewDocument, u32, u32, u32) {
    let mut doc = ReviewDocument::from_paragraphs([
        "Base clause SECRET_DELETED_PRICE_999 remains binding.",
        "Second paragraph moves TARGET_CLAUSE_OK here.",
    ])
    .expect("review doc");

    // 1. Deletion of SECRET_DELETED_PRICE_999 by BobCounsel.
    let del_start = "Base clause ".chars().count();
    let del_end = del_start + "SECRET_DELETED_PRICE_999".chars().count();
    doc.track_deletion(
        0,
        del_start,
        del_end,
        attr(1, "BobCounsel", "2024-06-15T09:00:00Z"),
    )
    .expect("track deletion");

    // 2. Insertion by AliceReviewer.
    doc.track_insertion(
        0,
        del_end,
        " ACCEPTED_FINAL_PRICE_500",
        attr(2, "AliceReviewer", "2024-06-15T09:05:00Z"),
    )
    .expect("track insertion");

    // 3. Run-level format change by CarolFormat with previous color DEADBEEF.
    doc.track_run_format_change(
        0,
        0,
        4,
        "<w:b/>",
        attr(3, "CarolFormat", "2024-06-15T09:10:00Z"),
    )
    .expect("track format");

    // 4. Move clause within paragraph 1 by AliceReviewer.
    let mv_start = "Second paragraph moves ".chars().count();
    let mv_end = mv_start + "TARGET_CLAUSE_OK".chars().count();
    doc.track_move(
        1,
        mv_start,
        mv_end,
        1,
        0,
        attr(4, "AliceReviewer", "2024-06-15T09:15:00Z"),
    )
    .expect("track move");

    // 5. Root comment with rare CJK char U+9F98 ('龘') + reply + resolved comment.
    let root_id = 10u32;
    let reply_id = 11u32;
    let resolved_id = 12u32;
    doc.add_comment(
        attr(root_id, "DaveNegotiator", "2024-06-15T09:20:00Z"),
        "SECRET_COMMENT_ALPHA 龘",
        0,
        0,
        4,
    )
    .expect("root comment");
    doc.reply_to_comment(
        root_id,
        attr(reply_id, "DaveReplyer", "2024-06-15T09:25:00Z"),
        "SECRET_REPLY_BETA",
    )
    .expect("reply comment");
    doc.add_comment(
        attr(resolved_id, "EveResolved", "2024-06-15T09:30:00Z"),
        "RESOLVED_NOTE_GAMMA",
        1,
        0,
        6,
    )
    .expect("resolved comment");
    doc.resolve_comment(resolved_id).expect("resolve comment");

    (doc, root_id, reply_id, resolved_id)
}

#[test]
fn clean_copy_has_zero_leakage_and_identical_pagination_to_with_markup() {
    let (review, root_id, _reply_id, resolved_id) = build_rich_review_document();
    let snapshot_before = review.to_ooxml_fragments().expect("ooxml snapshot");

    let clean_opts = PdfExportOptions {
        markup_mode: PdfMarkupMode::CleanCopy,
        title: Some("Master Service Agreement".to_string()),
        ..PdfExportOptions::default()
    };
    let clean = export_review_pdf(&review, &clean_opts).expect("clean export");
    let clean_pdf = parse_and_validate_pdf(&clean.bytes);
    assert_eq!(clean.markup_annotation_count, 0);
    assert!(clean_pdf.root_id == 1);
    assert!(clean_pdf.info_id == 7);
    assert!(clean_pdf.size >= clean_pdf.xref_offsets.len());

    let clean_text = clean_pdf.all_searchable_text();
    let clean_hex = clean_pdf.decoded_hex_utf16_strings().join("\n");
    let raw_lossy = String::from_utf8_lossy(&clean.bytes);
    let info = String::from_utf8_lossy(clean_pdf.object_body(clean_pdf.info_id));

    // Accepted body text IS present.
    assert!(clean_text.contains("ACCEPTED_FINAL_PRICE_500"));
    assert!(clean_text.contains("TARGET_CLAUSE_OK"));

    // ZERO leakage of deleted text, comments, replies, authors, timestamps, markers, XMP, rare glyph.
    for forbidden in [
        "SECRET_DELETED_PRICE_999",
        "SECRET_COMMENT_ALPHA",
        "SECRET_REPLY_BETA",
        "RESOLVED_NOTE_GAMMA",
        "BobCounsel",
        "AliceReviewer",
        "CarolFormat",
        "DaveNegotiator",
        "DaveReplyer",
        "EveResolved",
        "2024-06-15T09:",
        "2024061509",
        "9F98",
        "龘",
        "[INS",
        "[DEL",
        "[CMT",
        "[REPLY",
        "[MOVE",
        "[FMT",
        "/Subtype /Text",
        "/Author",
        "/Subject",
        "/Keywords",
        "/Metadata",
        "move_alpha",
    ] {
        assert!(
            !raw_lossy.contains(forbidden),
            "raw CleanCopy bytes leaked {forbidden:?}"
        );
        assert!(
            !clean_text.contains(forbidden),
            "decompressed CleanCopy stream leaked {forbidden:?}"
        );
        assert!(
            !clean_hex.contains(forbidden),
            "UTF-16BE CleanCopy hex leaked {forbidden:?}"
        );
    }
    assert!(info.contains("/Producer (Setjoin DOCX PDF Exporter)"));
    assert!(info.contains("/Title (Master Service Agreement)"));
    assert!(!clean.used_unicode_font);

    // WithMarkup renders all revisions and comments without disturbing body pagination.
    let markup_opts = PdfExportOptions {
        markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::all()),
        ..PdfExportOptions::default()
    };
    let markup = export_review_pdf(&review, &markup_opts).expect("markup export");
    let markup_pdf = parse_and_validate_pdf(&markup.bytes);
    assert_eq!(markup.total_pages, clean.total_pages);
    assert_eq!(markup.exported_pages, clean.exported_pages);
    assert_eq!(markup.markup_annotation_count, 7); // 4 revisions + 3 comments
    assert!(markup.used_unicode_font); // rare CJK char in comment

    let markup_text = markup_pdf.all_searchable_text();
    let markup_hex = markup_pdf.decoded_hex_utf16_strings().join("\n");
    for expected in [
        "SECRET_DELETED_PRICE_999",
        "ACCEPTED_FINAL_PRICE_500",
        "SECRET_COMMENT_ALPHA",
        "SECRET_REPLY_BETA",
        "RESOLVED_NOTE_GAMMA",
        "BobCounsel",
        "AliceReviewer",
        "CarolFormat",
        "DaveNegotiator",
        "DaveReplyer",
        "EveResolved",
        "[DEL #1]",
        "[INS #2]",
        "[FMT #3]",
        "[MOVE #4]",
        "[CMT #10]",
        "[REPLY #11->#10]",
        "[CMT #12]",
        "[resolved]",
        "/Subtype /Text",
    ] {
        assert!(
            markup_text.contains(expected) || markup_hex.contains(expected),
            "WithMarkup missing {expected:?}"
        );
    }

    // Selected comments filter: keep ONLY root_id, leak ZERO reply/resolved data.
    let selected_opts = PdfExportOptions {
        markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::with_selected_comments([root_id])),
        ..PdfExportOptions::default()
    };
    let selected = export_review_pdf(&review, &selected_opts).expect("selected export");
    let selected_pdf = parse_and_validate_pdf(&selected.bytes);
    let selected_all = selected_pdf.all_searchable_text();
    assert_eq!(selected.markup_annotation_count, 5); // 4 revisions + 1 selected comment
    assert!(selected_all.contains("SECRET_COMMENT_ALPHA"));
    assert!(!selected_all.contains("SECRET_REPLY_BETA"));
    assert!(!selected_all.contains("DaveReplyer"));
    assert!(!selected_all.contains("RESOLVED_NOTE_GAMMA"));
    assert!(!selected_all.contains("EveResolved"));

    // UnresolvedOnly filter excludes resolved comment.
    let unresolved_opts = PdfExportOptions {
        markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions {
            include_revisions: false,
            revision_ids: None,
            comments: CommentFilter::UnresolvedOnly,
        }),
        ..PdfExportOptions::default()
    };
    let unresolved = export_review_pdf(&review, &unresolved_opts).expect("unresolved export");
    let unresolved_pdf = parse_and_validate_pdf(&unresolved.bytes);
    let unresolved_all = unresolved_pdf.all_searchable_text();
    assert_eq!(unresolved.markup_annotation_count, 2); // root + reply
    assert!(unresolved_all.contains("SECRET_COMMENT_ALPHA"));
    assert!(unresolved_all.contains("SECRET_REPLY_BETA"));
    assert!(!unresolved_all.contains("RESOLVED_NOTE_GAMMA"));
    assert!(!unresolved_all.contains("EveResolved"));
    assert!(!unresolved_all.contains("BobCounsel"));
    assert!(!unresolved_all.contains("SECRET_DELETED_PRICE_999"));

    // Hidden revision IDs filter: show ONLY revision #2, hide deletion #1 completely.
    let hidden_rev_opts = PdfExportOptions {
        markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions {
            include_revisions: true,
            revision_ids: Some(BTreeSet::from([2])),
            comments: CommentFilter::None,
        }),
        ..PdfExportOptions::default()
    };
    let hidden_rev = export_review_pdf(&review, &hidden_rev_opts).expect("hidden rev export");
    let hidden_rev_pdf = parse_and_validate_pdf(&hidden_rev.bytes);
    let hidden_rev_all = hidden_rev_pdf.all_searchable_text();
    assert_eq!(hidden_rev.markup_annotation_count, 1);
    assert!(hidden_rev_all.contains("[INS #2]"));
    assert!(!hidden_rev_all.contains("SECRET_DELETED_PRICE_999"));
    assert!(!hidden_rev_all.contains("BobCounsel"));
    assert!(!hidden_rev_all.contains("CarolFormat"));
    assert!(!hidden_rev_all.contains("SECRET_COMMENT_ALPHA"));
    assert_ne!(resolved_id, root_id);

    // Reading order check: body text appears BEFORE markup callouts in page 1 content stream.
    let markup_stream = markup_pdf.all_searchable_text();
    let body_pos = markup_stream
        .find("ACCEPTED_FINAL_PRICE_500")
        .expect("body text");
    let callout_pos = markup_stream.find("[DEL #1]").expect("callout text");
    assert!(body_pos < callout_pos, "body must precede markup callouts");

    // Source ReviewDocument is completely untouched.
    assert_eq!(
        review.to_ooxml_fragments().expect("after snapshot"),
        snapshot_before
    );
}

#[test]
fn page_ranges_preserve_full_doc_numbering_and_exclude_unselected_pages() {
    let mut section = Section::a4();
    section.headers = HeaderFooterBinding::new().with_odd(HeaderFooterContent::text("HEADER-TOP"));
    section.footers = HeaderFooterBinding::new().with_odd(HeaderFooterContent::page_of_total());

    let mut layout_doc = LayoutDocument::new(section);
    layout_doc.append_paragraph(LayoutParagraph::text("PAGE_ONE_ALPHA"));
    layout_doc
        .append_paragraph(LayoutParagraph::text("PAGE_TWO_BETA").with_page_break_before(true));
    layout_doc
        .append_paragraph(LayoutParagraph::text("PAGE_THREE_GAMMA").with_page_break_before(true));

    let full = export_layout_pdf(&layout_doc, &PdfExportOptions::default()).expect("full export");
    assert_eq!(full.total_pages, 3);
    assert_eq!(full.exported_pages, vec![1, 2, 3]);
    parse_and_validate_pdf(&full.bytes);

    // Export page 2 only: full numbering "2 / 3" preserved, page 1 & 3 absent.
    let p2_opts = PdfExportOptions {
        page_selection: PdfPageSelection::parse("2").expect("parse single"),
        ..PdfExportOptions::default()
    };
    let p2 = export_layout_pdf(&layout_doc, &p2_opts).expect("page 2 export");
    let p2_pdf = parse_and_validate_pdf(&p2.bytes);
    assert_eq!(p2.total_pages, 3);
    assert_eq!(p2.exported_pages, vec![2]);
    let p2_text = p2_pdf.all_searchable_text();
    assert!(p2_text.contains("HEADER-TOP"));
    assert!(p2_text.contains("PAGE_TWO_BETA"));
    assert!(p2_text.contains("2 / 3"));
    assert!(!p2_text.contains("PAGE_ONE_ALPHA"));
    assert!(!p2_text.contains("PAGE_THREE_GAMMA"));

    // Multi-range "1,3" exports pages 1 and 3 only.
    let p13_opts = PdfExportOptions {
        page_selection: PdfPageSelection::parse("1, 3").expect("parse multi"),
        ..PdfExportOptions::default()
    };
    let p13 = export_layout_pdf(&layout_doc, &p13_opts).expect("pages 1,3 export");
    let p13_pdf = parse_and_validate_pdf(&p13.bytes);
    assert_eq!(p13.exported_pages, vec![1, 3]);
    let p13_text = p13_pdf.all_searchable_text();
    assert!(p13_text.contains("PAGE_ONE_ALPHA"));
    assert!(p13_text.contains("PAGE_THREE_GAMMA"));
    assert!(!p13_text.contains("PAGE_TWO_BETA"));

    // Structured Range with overlap deduplicates cleanly.
    let overlap_opts = PdfExportOptions {
        page_selection: PdfPageSelection::Ranges(vec![
            PageRange::range(1, 2),
            PageRange::range(2, 3),
        ]),
        ..PdfExportOptions::default()
    };
    let overlap = export_layout_pdf(&layout_doc, &overlap_opts).expect("overlap export");
    assert_eq!(overlap.exported_pages, vec![1, 2, 3]);

    // Out-of-bounds fails cleanly and retrying with valid selection succeeds.
    let bad_opts = PdfExportOptions {
        page_selection: PdfPageSelection::parse("1-4").expect("syntax valid"),
        ..PdfExportOptions::default()
    };
    let err = export_layout_pdf(&layout_doc, &bad_opts).expect_err("out of bounds");
    assert!(matches!(err, PdfExportError::InvalidPageRange { .. }));
    let retry = export_layout_pdf(&layout_doc, &PdfExportOptions::default()).expect("retry ok");
    assert_eq!(retry.exported_pages, vec![1, 2, 3]);
}

#[test]
fn cjk_and_supplementary_unicode_emit_type0_and_roundtrip_to_unicode() {
    let mut layout_doc = LayoutDocument::new(Section::a4());
    layout_doc.append_paragraph(LayoutParagraph::text(
        "Contract 合同 日本語 한국어 𠮷野家 \u{20000} end.",
    ));
    let opts = PdfExportOptions {
        markup_mode: PdfMarkupMode::CleanCopy,
        ..PdfExportOptions::default()
    };
    let res = export_layout_pdf(&layout_doc, &opts).expect("cjk export");
    assert!(res.used_unicode_font);
    let pdf = parse_and_validate_pdf(&res.bytes);
    let all = pdf.all_searchable_text();
    assert!(all.contains("/Subtype /Type0"));
    assert!(all.contains("/Subtype /CIDFontType0"));
    assert!(all.contains("/Encoding /UniGB-UTF16-H"));
    assert!(all.contains("/BaseFont /STSong-Light"));
    assert!(all.contains("/Supplement 4"));
    assert!(all.contains("/DW 1000"));
    assert!(all.contains("/ToUnicode "));
    assert!(all.contains("<5408> <5408>")); // 合
    assert!(all.contains("<540C> <540C>")); // 同
    assert!(all.contains("<D800DC00> <DBFFDFFF>")); // exact surrogate codespace
    assert!(all.contains("<D840DC00> <D840DC00>")); // U+20000 surrogate pair

    let hex_strings = pdf.decoded_hex_utf16_strings().join(" ");
    assert!(hex_strings.contains("合同"));
    assert!(hex_strings.contains("日本語"));
    assert!(hex_strings.contains("한국어"));
    assert!(hex_strings.contains("\u{20000}"));
}

// Resolve the complete resource dictionary on each page. A valid font or
// CMap elsewhere in the file cannot make a misbound text run selectable.
fn assert_contract_fonts(pdf: &ParsedPdf, fonts: &str) {
    let mut refs = fonts.split_ascii_whitespace();
    let mut resolve = |key: &str| {
        assert_eq!(refs.next(), Some(key));
        let id = refs.next().unwrap().parse().unwrap();
        assert_eq!(refs.next(), Some("0"));
        assert_eq!(refs.next(), Some("R"));
        std::str::from_utf8(pdf.object_body(id)).unwrap()
    };
    for (key, face) in [
        ("/F1", "Helvetica"),
        ("/F2", "Helvetica-Bold"),
        ("/F3", "Helvetica-Oblique"),
        ("/F4", "Helvetica-BoldOblique"),
    ] {
        assert!(resolve(key).starts_with(&format!(
            "<< /Type /Font /Subtype /Type1 /BaseFont /{face} /Encoding /WinAnsiEncoding "
        )));
    }
    let font = resolve("/F5");
    assert_eq!(refs.next(), None);
    let cid = extract_ref_num(font, "/DescendantFonts [");
    let cmap = extract_ref_num(font, "/ToUnicode ");
    assert_eq!(
        font,
        format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /STSong-Light \
             /Encoding /UniGB-UTF16-H /DescendantFonts [{cid} 0 R] /ToUnicode {cmap} 0 R >>"
        )
    );
    let child = std::str::from_utf8(pdf.object_body(cid)).unwrap();
    assert!(child.starts_with("<< /Type /Font /Subtype /CIDFontType0 /BaseFont /STSong-Light "));
    let descriptor = pdf.object_body(extract_ref_num(child, "/FontDescriptor "));
    assert!(descriptor.starts_with(b"<< /Type /FontDescriptor /FontName /STSong-Light "));
    let mapping = extract_and_maybe_decompress_stream(pdf.object_body(cmap)).unwrap();
    let mapping = std::str::from_utf8(&mapping).unwrap();
    assert!(mapping.contains(
        "<D800DC00> <DBFFDFFF>\nendcodespacerange\n\
         2 beginbfchar\n<5408> <5408>\n<540C> <540C>\nendbfchar\n\
         1 beginbfchar\n<D840DC00> <D840DC00>\nendbfchar\nendcmap"
    ));
}

#[test]
fn clean_cjk_pages_bind_selectable_runs_and_exclude_private_glyphs() {
    let author = |id| attr(id, "Reviewer", "2024-06-15T09:00:00Z");
    let mut review = ReviewDocument::from_paragraphs(["A合同龘", "B"]).unwrap();
    review.track_deletion(0, 3, 4, author(1)).unwrap();
    review
        .track_insertion(1, 1, "\u{20000}", author(2))
        .unwrap();
    review
        .track_paragraph_format_change(1, "<w:pageBreakBefore/>", author(3))
        .unwrap();
    review.add_comment(author(4), "密", 0, 1, 3).unwrap();
    review.reply_to_comment(4, author(5), "\u{20001}").unwrap();
    let original = review.clone();
    let marked = export_review_pdf(
        &review,
        &PdfExportOptions {
            markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::all()),
            ..PdfExportOptions::default()
        },
    )
    .unwrap();
    assert_eq!(marked.markup_annotation_count, 5);
    let marked_text = parse_and_validate_pdf(&marked.bytes).all_searchable_text();
    for code in ["9F98", "5BC6", "D840DC01"] {
        assert!(marked_text.contains(&format!("<{code}> <{code}>")));
    }

    // Compare every byte, including annotations, metadata and the shared CMap,
    // against a layout that has never seen the review history.
    let options = PdfExportOptions::default();
    let clean = export_review_pdf(&review, &options).unwrap();
    let mut accepted = LayoutDocument::new(options.section.clone());
    accepted.append_paragraph(LayoutParagraph::text("A合同"));
    accepted.append_paragraph(LayoutParagraph::text("B\u{20000}").with_page_break_before(true));
    assert_eq!(clean, export_layout_pdf(&accepted, &options).unwrap());
    assert_eq!(review, original);
    assert_eq!(clean.exported_pages, [1, 2]);
    assert_eq!(clean.markup_annotation_count, 0);
    assert!(clean.used_unicode_font);

    let pdf = parse_and_validate_pdf(&clean.bytes);
    let object = |id| std::str::from_utf8(pdf.object_body(id)).unwrap();
    let tree = object(extract_ref_num(object(pdf.root_id), "/Pages "));
    let kids = tree
        .strip_prefix("<< /Type /Pages /Kids [")
        .and_then(|s| s.strip_suffix(" 0 R] /Count 2 >>"))
        .unwrap();
    let (first, second) = kids.split_once(" 0 R ").unwrap();
    for (kid, latin, cjk) in [(first, "(A)", "<5408540C>"), (second, "(B)", "<D840DC00>")] {
        let page = object(kid.parse().unwrap());
        let resources = page
            .strip_prefix(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595.300 841.900] \
                 /Resources << /Font << ",
            )
            .unwrap();
        let (fonts, contents) = resources.split_once(" >> >> /Contents ").unwrap();
        assert_contract_fonts(&pdf, fonts);

        let id = contents.strip_suffix(" 0 R >>").unwrap().parse().unwrap();
        let stream = extract_and_maybe_decompress_stream(pdf.object_body(id)).unwrap();
        let body = std::str::from_utf8(&stream).unwrap();
        let mut lines = body.lines();
        assert_eq!(lines.next(), Some("0 g"));
        for (font, operand) in [("/F1", latin), ("/F5", cjk)] {
            assert_eq!(lines.next(), Some("BT"));
            assert_eq!(lines.next().unwrap(), format!("{font} 10.500 Tf"));
            let (_, shown) = lines.next().unwrap().split_once(" Tm ").unwrap();
            assert_eq!(shown, format!("{operand} Tj"));
            assert_eq!(lines.next(), Some("ET"));
        }
        assert_eq!(lines.next(), None);
    }
}

#[test]
fn hyperlinks_emit_safe_annots_escape_literals_and_reject_unsafe_schemes() {
    let mut layout_doc = LayoutDocument::new(Section::a4());
    layout_doc.append_paragraph(LayoutParagraph::text(
        "Portal https://example.com/terms, docs http://a.example/x mailto:legal@example.com; ignore javascript:alert(1) data:text/html,hi file:///etc/passwd.",
    ));
    layout_doc.append_paragraph(LayoutParagraph::text("Click Reference Link and 合同路径."));

    let opts = PdfExportOptions {
        hyperlinks: vec![
            PdfHyperlink {
                paragraph_index: 1,
                text: "Reference Link".to_string(),
                uri: "https://example.com/a(b)".to_string(),
            },
            PdfHyperlink {
                paragraph_index: 1,
                text: "合同路径".to_string(),
                uri: "https://example.com/合同".to_string(),
            },
        ],
        ..PdfExportOptions::default()
    };
    let res = export_layout_pdf(&layout_doc, &opts).expect("hyperlink export");
    assert_eq!(res.hyperlink_count, 5);
    let pdf = parse_and_validate_pdf(&res.bytes);
    let all = pdf.all_searchable_text();
    assert!(all.contains("/Subtype /Link"));
    assert!(all.contains("/URI (https://example.com/terms)"));
    assert!(all.contains("/URI (http://a.example/x)"));
    assert!(all.contains("/URI (mailto:legal@example.com)"));
    assert!(all.contains("/URI (https://example.com/a\\(b\\))"));
    assert!(all.contains("/URI (https://example.com/%E5%90%88%E5%90%8C)"));
    assert!(!all.contains("/URI (javascript:"));
    assert!(!all.contains("/URI (data:"));
    assert!(!all.contains("/URI (file:"));

    // Auto-detect off suppresses auto links while explicit links remain.
    let no_auto = PdfExportOptions {
        auto_detect_links: false,
        hyperlinks: vec![PdfHyperlink {
            paragraph_index: 1,
            text: "Reference Link".to_string(),
            uri: "https://example.com/only".to_string(),
        }],
        ..PdfExportOptions::default()
    };
    let no_auto_res = export_layout_pdf(&layout_doc, &no_auto).expect("no-auto export");
    assert_eq!(no_auto_res.hyperlink_count, 1);

    // Unsafe explicit hyperlink fails atomically before emitting PDF.
    let unsafe_opts = PdfExportOptions {
        hyperlinks: vec![PdfHyperlink {
            paragraph_index: 0,
            text: "Portal".to_string(),
            uri: "javascript:alert(1)".to_string(),
        }],
        ..PdfExportOptions::default()
    };
    let err = export_layout_pdf(&layout_doc, &unsafe_opts).expect_err("unsafe rejected");
    assert!(matches!(err, PdfExportError::UnsafeHyperlinkUri { .. }));

    // Empty explicit link text fails atomically.
    let empty_text_opts = PdfExportOptions {
        hyperlinks: vec![PdfHyperlink {
            paragraph_index: 0,
            text: String::new(),
            uri: "https://example.com".to_string(),
        }],
        ..PdfExportOptions::default()
    };
    assert!(matches!(
        export_layout_pdf(&layout_doc, &empty_text_opts),
        Err(PdfExportError::UnsafeHyperlinkUri { .. })
    ));
}

#[test]
fn b01_document_export_and_retry_after_readonly_or_error_leave_source_unchanged() {
    let bytes = support::package_with_body(support::contract_body());
    let doc = Document::open(&bytes).expect("open editable docx");
    let before = doc.save().expect("save before");
    let res = export_document_pdf(&doc, &PdfExportOptions::default()).expect("export docx pdf");
    let pdf = parse_and_validate_pdf(&res.bytes);
    assert!(res.used_unicode_font);
    let hex = pdf.decoded_hex_utf16_strings().join(" ");
    assert!(hex.contains("星河科技有限公司"));
    assert!(pdf.all_searchable_text().contains("Agreement"));
    assert_eq!(doc.save().expect("save after"), before);

    // Read-only DOCX fails cleanly without mutating bytes.
    let ro_bytes = support::package_with_parts(
        support::contract_body(),
        &[("word/comments.xml", b"<w:comments/>")],
    );
    let ro_doc = Document::open(&ro_bytes).expect("open readonly docx");
    let err =
        export_document_pdf(&ro_doc, &PdfExportOptions::default()).expect_err("readonly refused");
    assert!(matches!(
        err,
        PdfExportError::Layout(LayoutError::ReadOnlyDocument { .. })
    ));
    assert!(!ro_doc.read_only_reasons().is_empty());
}

#[test]
fn multisection_layout_with_missing_font_and_margin_callout_strip() {
    let mut s1 = Section::a4().with_margins(Margins::all(720)); // narrow margins -> bottom strip callout path
    s1.headers = HeaderFooterBinding::new().with_odd(HeaderFooterContent::text("SEC1"));
    let mut s2 = Section::new(PaperSize::Letter, Orientation::Landscape)
        .with_page_numbering(PageNumbering::start_at(10));
    s2.footers = HeaderFooterBinding::new().with_odd(HeaderFooterContent::page_of_total());

    let mut layout_doc = LayoutDocument::new(s1);
    layout_doc.append_paragraph(LayoutParagraph::new(vec![LayoutRun::plain(
        "Missing font run",
    )
    .with_latin_font("NonExistentFontXYZ")]));
    layout_doc.push_section(s2);
    layout_doc
        .append_paragraph_in_section(1, LayoutParagraph::text("Landscape section 2"))
        .expect("append section 2");

    let opts = PdfExportOptions {
        metrics: FontMetricsTable::synthetic(),
        ..PdfExportOptions::default()
    };
    let res = export_layout_pdf(&layout_doc, &opts).expect("multisection export");
    assert_eq!(res.total_pages, 2);
    assert!(!res.diagnostics.is_empty());
    let pdf = parse_and_validate_pdf(&res.bytes);
    let all = pdf.all_searchable_text();
    assert!(all.contains("SEC1"));
    assert!(all.contains("10 / 2"));
    assert!(all.contains("/MediaBox [0 0 792.000 612.000]")); // Letter landscape in points

    // Exercise narrow-margin bottom strip markup path on ReviewDocument.
    let (review, _, _, _) = build_rich_review_document();
    let narrow_opts = PdfExportOptions {
        section: Section::a4().with_margins(Margins::all(720)), // right margin = 36 pt < 110 pt
        markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::all()),
        ..PdfExportOptions::default()
    };
    let narrow = export_review_pdf(&review, &narrow_opts).expect("narrow markup export");
    let narrow_pdf = parse_and_validate_pdf(&narrow.bytes);
    assert!(narrow_pdf.all_searchable_text().contains("[DEL #1]"));
}

#[test]
fn review_export_retry_after_unsafe_uri_leaves_review_identical() {
    let (review, _, _, _) = build_rich_review_document();
    let before = review.to_ooxml_fragments().expect("before");

    let bad = PdfExportOptions {
        hyperlinks: vec![PdfHyperlink {
            paragraph_index: 0,
            text: "Base".to_string(),
            uri: "data:text/html,<script>alert(1)</script>".to_string(),
        }],
        ..PdfExportOptions::default()
    };
    assert!(matches!(
        export_review_pdf(&review, &bad),
        Err(PdfExportError::UnsafeHyperlinkUri { .. })
    ));
    assert_eq!(review.to_ooxml_fragments().expect("after"), before);

    let ok = export_review_pdf(&review, &PdfExportOptions::default()).expect("retry ok");
    parse_and_validate_pdf(&ok.bytes);
    assert_eq!(review.to_ooxml_fragments().expect("after retry"), before);
}

#[test]
fn filtered_with_markup_strips_hidden_nested_delete_in_insert_and_insert_in_delete() {
    // Case A: Delete nested inside visible Insert, Delete hidden via revision_ids.
    let mut del_in_ins = ReviewDocument::from_text("Prefix suffix.").expect("doc");
    let ins_at = "Prefix ".chars().count();
    del_in_ins
        .track_insertion(
            0,
            ins_at,
            "KEEP_A SECRET_INNER_DEL_龘 KEEP_B",
            attr(1, "AliceOuter", "2024-06-15T10:00:00Z"),
        )
        .expect("outer insert");
    let inner_start = ins_at + "KEEP_A ".chars().count();
    let inner_end = inner_start + "SECRET_INNER_DEL_龘".chars().count();
    del_in_ins
        .track_deletion(
            0,
            inner_start,
            inner_end,
            attr(2, "AliceOuter", "2024-06-15T10:01:00Z"),
        )
        .expect("inner delete");

    let opts_a = PdfExportOptions {
        markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions {
            include_revisions: true,
            revision_ids: Some(BTreeSet::from([1])),
            comments: CommentFilter::None,
        }),
        ..PdfExportOptions::default()
    };
    let res_a = export_review_pdf(&del_in_ins, &opts_a).expect("export del-in-ins");
    let pdf_a = parse_and_validate_pdf(&res_a.bytes);
    let raw_a = String::from_utf8_lossy(&res_a.bytes);
    let all_a = pdf_a.all_searchable_text();
    let hex_a = pdf_a.decoded_hex_utf16_strings().join("\n");
    assert!(all_a.contains("[INS #1]"));
    assert!(all_a.contains("KEEP_A"));
    assert!(all_a.contains("KEEP_B"));
    assert!(!res_a.used_unicode_font);
    for forbidden in ["SECRET_INNER_DEL", "9F98", "龘", "[DEL #2]"] {
        assert!(!raw_a.contains(forbidden), "raw A leaked {forbidden}");
        assert!(!all_a.contains(forbidden), "stream A leaked {forbidden}");
        assert!(!hex_a.contains(forbidden), "hex A leaked {forbidden}");
    }

    // Case B: Insert nested inside visible Delete, Insert hidden via revision_ids.
    let mut ins_in_del =
        ReviewDocument::from_text("Start OUTER_LEFT OUTER_RIGHT end.").expect("doc");
    let del_start = "Start ".chars().count();
    let del_end = del_start + "OUTER_LEFT OUTER_RIGHT".chars().count();
    ins_in_del
        .track_deletion(
            0,
            del_start,
            del_end,
            attr(10, "BobOuter", "2024-06-15T10:05:00Z"),
        )
        .expect("outer delete");
    let inner_ins_at = del_start + "OUTER_LEFT ".chars().count();
    ins_in_del
        .track_insertion(
            0,
            inner_ins_at,
            "SECRET_INNER_INS_龘 ",
            attr(11, "BobOuter", "2024-06-15T10:06:00Z"),
        )
        .expect("inner insert");

    let opts_b = PdfExportOptions {
        markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions {
            include_revisions: true,
            revision_ids: Some(BTreeSet::from([10])),
            comments: CommentFilter::None,
        }),
        ..PdfExportOptions::default()
    };
    let res_b = export_review_pdf(&ins_in_del, &opts_b).expect("export ins-in-del");
    let pdf_b = parse_and_validate_pdf(&res_b.bytes);
    let raw_b = String::from_utf8_lossy(&res_b.bytes);
    let all_b = pdf_b.all_searchable_text();
    let hex_b = pdf_b.decoded_hex_utf16_strings().join("\n");
    assert!(all_b.contains("[DEL #10]"));
    assert!(all_b.contains("OUTER_LEFT"));
    assert!(all_b.contains("OUTER_RIGHT"));
    assert!(!res_b.used_unicode_font);
    for forbidden in ["SECRET_INNER_INS", "9F98", "龘", "[INS #11]"] {
        assert!(!raw_b.contains(forbidden), "raw B leaked {forbidden}");
        assert!(!all_b.contains(forbidden), "stream B leaked {forbidden}");
        assert!(!hex_b.contains(forbidden), "hex B leaked {forbidden}");
    }
}

#[test]
fn multipage_paragraph_anchors_markup_on_actual_page_not_first_page() {
    // Build a single paragraph with many hard-break lines so it spans >= 2 pages.
    let mut parts = Vec::new();
    for i in 0..80 {
        if i == 2 {
            parts.push(format!("LINE_{i:02}_PAGE1_MARKER"));
        } else if i == 70 {
            parts.push(format!("LINE_{i:02}_PAGE2_MARKER"));
        } else {
            parts.push(format!(
                "LINE_{i:02}_FILLER_CONTENT_FOR_MULTIPAGE_PARAGRAPH"
            ));
        }
    }
    let text = parts.join("\n");
    let p1_offset = text.find("LINE_02_PAGE1_MARKER").expect("p1 marker");
    let p2_offset = text.find("LINE_70_PAGE2_MARKER").expect("p2 marker");

    let mut review = ReviewDocument::from_text(&text).expect("multipage review");
    review
        .add_comment(
            attr(1, "AliceP1", "2024-06-15T11:00:00Z"),
            "COMMENT_ON_PAGE_ONE_ONLY",
            0,
            p1_offset,
            p1_offset + "LINE_02_PAGE1_MARKER".len(),
        )
        .expect("p1 comment");
    review
        .add_comment(
            attr(2, "BobP2", "2024-06-15T11:01:00Z"),
            "COMMENT_ON_PAGE_TWO_ONLY",
            0,
            p2_offset,
            p2_offset + "LINE_70_PAGE2_MARKER".len(),
        )
        .expect("p2 comment");

    let full_opts = PdfExportOptions {
        markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::all()),
        ..PdfExportOptions::default()
    };
    let full = export_review_pdf(&review, &full_opts).expect("full multipage");
    assert!(
        full.total_pages >= 2,
        "expected >= 2 pages, got {}",
        full.total_pages
    );

    // Export page 2 alone: page 2 comment MUST appear; page 1 comment MUST NOT.
    let p2_opts = PdfExportOptions {
        markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::all()),
        page_selection: PdfPageSelection::parse("2").expect("page 2"),
        ..PdfExportOptions::default()
    };
    let p2 = export_review_pdf(&review, &p2_opts).expect("page 2 export");
    let p2_pdf = parse_and_validate_pdf(&p2.bytes);
    let p2_all = p2_pdf.all_searchable_text();
    assert!(p2_all.contains("LINE_70_PAGE2_MARKER"));
    assert!(p2_all.contains("COMMENT_ON_PAGE_TWO_ONLY"));
    assert!(p2_all.contains("/F 4"));
    assert!(!p2_all.contains("COMMENT_ON_PAGE_ONE_ONLY"));
    assert!(!p2_all.contains("AliceP1"));
}

#[test]
fn overflow_markup_callouts_emit_printable_continuation_pages_and_print_flag() {
    let mut review = ReviewDocument::from_text("Short contract body.").expect("doc");
    // Add 45 long comments so margin/strip callout area overflows cleanly.
    for i in 1..=45u32 {
        let body = format!(
            "OVERFLOW_COMMENT_{i:02}_TOKEN {}",
            "Detailed legal review note for clause verification. ".repeat(4)
        );
        review
            .add_comment(
                attr(i, "OverflowReviewer", "2024-06-15T12:00:00Z"),
                &body,
                0,
                0,
                5,
            )
            .expect("add overflow comment");
    }
    let opts = PdfExportOptions {
        section: Section::a4().with_margins(Margins::all(720)),
        markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::all()),
        ..PdfExportOptions::default()
    };
    let res = export_review_pdf(&review, &opts).expect("overflow export");
    let pdf = parse_and_validate_pdf(&res.bytes);
    let pages_obj = String::from_utf8_lossy(pdf.object_body(2));
    let emitted_count: usize = extract_ref_num(&pages_obj, "/Count ");
    assert!(
        emitted_count > res.total_pages,
        "expected continuation pages beyond body page count"
    );

    // Every single comment token MUST appear inside printable content streams
    // (not just in /Annot /Contents!).
    let mut content_streams_text = String::new();
    for (_, body) in &pdf.objects {
        if let Some(payload) = extract_and_maybe_decompress_stream(body) {
            content_streams_text.push_str(&String::from_utf8_lossy(&payload));
            content_streams_text.push('\n');
        }
    }
    assert!(content_streams_text.contains("Markup Continuation - Page 1"));
    for i in 1..=45u32 {
        let token = format!("OVERFLOW_COMMENT_{i:02}_TOKEN");
        assert!(
            content_streams_text.contains(&token),
            "missing printable callout {token} in content streams"
        );
    }
    assert!(pdf
        .all_searchable_text()
        .contains("/Subtype /Text /Name /Comment /F 4"));
}

#[test]
fn non_default_font_size_tab_stops_and_non_ascii_auto_url_are_respected() {
    let mut layout_doc = LayoutDocument::new(Section::a4());
    layout_doc.append_paragraph(LayoutParagraph::new(vec![LayoutRun::plain(
        "A\tB\t参见https://example.com/合同。",
    )
    .with_size_half_points(28)]));
    let mut opts = PdfExportOptions::default();
    opts.layout_config = opts.layout_config.with_default_tab_stop_twips(1440); // 72.0 pt
    let res = export_layout_pdf(&layout_doc, &opts).expect("export sized + tabs");
    let pdf = parse_and_validate_pdf(&res.bytes);
    let all = pdf.all_searchable_text();

    // Font size 28 half-points -> 14.000 pt in PDF content stream.
    assert!(
        all.contains("/F1 14.000 Tf"),
        "expected 14pt font size in stream"
    );
    // Left margin = 72pt; first tab stop = 72 + 72 = 144.000 pt; second = 216.000 pt.
    assert!(all.contains("144.000 "), "expected tab stop at 144pt");
    assert!(all.contains("216.000 "), "expected tab stop at 216pt");
    // Non-ASCII auto-detected URL percent-encoded cleanly, trailing CJK period excluded.
    assert!(all.contains("/URI (https://example.com/%E5%90%88%E5%90%8C)"));
}

#[test]
fn hard_break_newlines_do_not_shift_markup_anchoring_onto_next_page() {
    // 50 short lines ("0123\n") with 45 lines fitting on page 1 (body height = 9638 twips,
    // 210 twips/line). On line 37 (0-indexed 36), raw offset is 180 (36 * 5):
    // - without excluding '\n', offset 180 lands at line 45 (page 2)
    // - excluding '\n', accepted offset is 144 (36 * 4) -> line 36 (page 1)
    let text = "0123\n".repeat(50);
    let line37_start = 36 * 5;
    let mut review = ReviewDocument::from_text(&text).expect("short-line review doc");
    review
        .add_comment(
            attr(1, "OffsetReviewer", "2024-06-15T14:50:00Z"),
            "LINE37_PAGE1_COMMENT",
            0,
            line37_start,
            line37_start + 4,
        )
        .expect("add comment on line 37");

    let section = Section::a4().with_margins(Margins::new(3600, 1440, 3600, 1440));
    let p1_opts = PdfExportOptions {
        section: section.clone(),
        markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::all()),
        page_selection: PdfPageSelection::parse("1").expect("page 1"),
        ..PdfExportOptions::default()
    };
    let p1 = export_review_pdf(&review, &p1_opts).expect("export page 1");
    assert!(
        p1.total_pages >= 2,
        "expected >= 2 pages, got {}",
        p1.total_pages
    );
    let p1_text = parse_and_validate_pdf(&p1.bytes).all_searchable_text();
    assert!(
        p1_text.contains("LINE37_PAGE1_COMMENT"),
        "expected line 37 comment on page 1"
    );

    let p2_opts = PdfExportOptions {
        section,
        markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::all()),
        page_selection: PdfPageSelection::parse("2").expect("page 2"),
        ..PdfExportOptions::default()
    };
    let p2 = export_review_pdf(&review, &p2_opts).expect("export page 2");
    let p2_text = parse_and_validate_pdf(&p2.bytes).all_searchable_text();
    assert!(
        !p2_text.contains("LINE37_PAGE1_COMMENT"),
        "line 37 comment must NOT spill onto page 2"
    );
}

#[test]
fn printable_note_and_title_keep_distinct_unicode_metadata_after_reopen() {
    let mut review = ReviewDocument::from_text("Delivery").expect("review");
    let author = attr(7, "李", "2024-06-15T09:00:00Z");
    review
        .add_comment(author, "字\n\u{20001}", 0, 0, 8)
        .expect("multiline comment");
    let mut options = PdfExportOptions {
        title: Some("方案 \u{20000}".into()),
        markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::all()),
        ..PdfExportOptions::default()
    };
    let before = export_review_pdf(&review, &options).expect("print before save");
    let fragments = review.to_ooxml_fragments().expect("save review");
    let reopened = ReviewDocument::from_ooxml_fragments(&fragments).expect("reopen review");
    let printed = export_review_pdf(&reopened, &options).expect("print after reopen");
    assert_eq!(printed, before);
    assert_eq!(printed.markup_annotation_count, 1);

    // Follow the page references. A visible callout alone cannot prove that
    // the printable note or its selectable text survived export.
    let pdf = parse_and_validate_pdf(&printed.bytes);
    let object = |id| std::str::from_utf8(pdf.object_body(id)).expect("ASCII PDF object");
    let pages = object(extract_ref_num(object(pdf.root_id), "/Pages "));
    let page = object(extract_ref_num(pages, "/Kids ["));
    let note = object(extract_ref_num(page, "/Annots ["));
    assert!(note.contains("/Subtype /Text /Name /Comment /F 4"));
    assert!(note.contains("/T <FEFF674E>"));
    assert!(note.contains("/Subj (Comment)"));
    // UTF-16BE "[CMT #7] 字\n\u{20001}" retains the line break in /Contents.
    let contents = "/Contents <FEFF005B0043004D0054002000230037005D00205B57000AD840DC01>";
    assert!(note.contains(contents));
    assert!(object(pdf.info_id).contains("/Title <FEFF65B968480020D840DC00>"));

    let content = object(extract_ref_num(page, "/Contents "));
    let font = object(extract_ref_num(page, "/F5 "));
    let cmap = object(extract_ref_num(font, "/ToUnicode "));
    for code in ["674E", "5B57", "D840DC01"] {
        assert!(content.contains(&format!(" Tm <{code}> Tj")));
        assert!(cmap.contains(&format!("<{code}> <{code}>")));
    }
    assert!(!cmap.contains("D840DC00"));

    options.markup_mode = PdfMarkupMode::CleanCopy;
    let clean = export_review_pdf(&reopened, &options).expect("clean print");
    let clean_pdf = parse_and_validate_pdf(&clean.bytes);
    let info = clean_pdf.object_body(clean_pdf.info_id);
    assert_eq!(info, pdf.object_body(pdf.info_id));
    assert_eq!(clean.markup_annotation_count, 0);
    assert!(!clean.used_unicode_font);
    assert!(!clean_pdf.all_searchable_text().contains("/Annots"));
}
