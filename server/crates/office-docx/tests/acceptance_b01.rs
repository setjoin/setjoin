//! Acceptance tests for the B01 (#993) narrow DOCX slice.
//!
//! All inputs are synthetic packages built in `support`; no real document,
//! network, database, credential or native Word process is involved.

mod support;

use std::fs;

use setjoin_office_docx::{Document, EditError, Limits, SaveCopyError, SaveError};
use support::{contract_body, document_text, package_with_body, paragraph_texts, unzip};

const ORIGINAL_P0: &str = "  甲方（Party A）：星河科技有限公司  Agreement";
const ORIGINAL_P2: &str = "第一段：交付日期为 2024 年 6 月 15 日。";

fn editable(bytes: &[u8]) -> Document {
    let document = Document::open(bytes).expect("synthetic contract opens");
    assert!(
        document.is_editable(),
        "reasons: {:?}",
        document.read_only_reasons()
    );
    assert!(document.read_only_reasons().is_empty());
    document
}

fn pseudo_random_text(len: usize) -> String {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push(char::from(b'a' + (state % 26) as u8));
    }
    out
}

fn raw_element<'a>(xml: &'a str, start_marker: &str, close: &str) -> &'a str {
    let start = xml.find(start_marker).expect("start marker exists");
    let end = xml[start..].find(close).expect("close marker exists") + start + close.len();
    &xml[start..end]
}

#[test]
fn opens_mixed_chinese_english_paragraphs_with_run_styles_and_whitespace() {
    let input = package_with_body(contract_body());
    let input_before = input.clone();
    let document = editable(&input);
    assert_eq!(input, input_before, "opening must not modify input bytes");
    assert!(!document.is_modified());

    let paragraphs = document.paragraphs().expect("editable paragraphs");
    assert_eq!(paragraphs.len(), 6);
    assert_eq!(
        paragraph_texts(&document),
        vec![
            ORIGINAL_P0.to_string(),
            "The parties agree to cooperate on the “星河” project.".to_string(),
            ORIGINAL_P2.to_string(),
            String::new(),
            "English closing paragraph.".to_string(),
            "  \tIndented\nnext line ".to_string(),
        ]
    );

    assert_eq!(paragraphs[0].style_id(), Some("ContractBody"));
    assert_eq!(paragraphs[1].style_id(), Some("ContractBody"));
    assert_eq!(paragraphs[2].style_id(), None);

    let p0_runs = paragraphs[0].runs();
    assert_eq!(p0_runs.len(), 2);
    let label = p0_runs[0].style();
    assert_eq!(label.run_style.as_deref(), Some("ContractLabel"));
    assert!(label.bold);
    assert!(!label.italic);
    assert!(!label.underline);
    assert!(!label.strike);
    assert_eq!(label.color.as_deref(), Some("1F3864"));
    assert_eq!(label.size_half_points, Some(24));
    assert_eq!(label.fonts.ascii.as_deref(), Some("Arial"));
    assert_eq!(label.fonts.h_ansi.as_deref(), Some("Arial"));
    assert_eq!(label.fonts.east_asia.as_deref(), Some("SimSun"));
    assert_eq!(p0_runs[0].text(), "  甲方（Party A）：星河科技有限公司  ");

    let agreement = p0_runs[1].style();
    assert!(agreement.italic);
    assert!(agreement.underline);
    assert!(!agreement.bold);
    assert_eq!(p0_runs[1].text(), "Agreement");

    // Explicit w:b w:val="0" is off but the rPr remains present; w:u w:val="none" is off.
    assert!(!paragraphs[2].runs()[0].style().bold);
    assert!(!paragraphs[5].runs()[0].style().underline);
    assert_eq!(
        paragraphs[5].runs()[0].style().color.as_deref(),
        Some("AA0000")
    );

    // Empty self-closing paragraph and exposed whitespace nodes.
    assert!(paragraphs[3].runs().is_empty());
    assert_eq!(paragraphs[3].text(), "");
    let whitespace_run = &paragraphs[5].runs()[0];
    assert_eq!(whitespace_run.text(), "  \tIndented\nnext line ");

    // No-edit save is byte-identical and is not a modification.
    assert_eq!(document.save().expect("no-edit save"), input);
    assert_eq!(input, input_before);
}

#[test]
fn author_edits_paragraph_and_run_then_saves_independent_reopenable_copy() {
    let input = package_with_body(contract_body());
    let input_before = input.clone();
    let original_parts = unzip(&input);
    let original_xml = document_text(&input);

    let mut document = editable(&input);
    let edited_p1 =
        "双方同意于 2024 年 7 月 15 日前交付 “星河” Phase 2；\t签字：Party A & Party B\n  ";
    document
        .set_paragraph_text(1, edited_p1)
        .expect("single-run paragraph replacement keeps rPr and pPr");
    document
        .set_run_text(0, 1, "Agreement — 协议")
        .expect("run edit keeps italic/underline rPr");
    assert!(document.is_modified());

    let saved = document.save().expect("edited copy saves");
    assert_ne!(saved, input);
    assert_eq!(input, input_before, "saving must not alter original bytes");
    assert_eq!(document.save().expect("deterministic second save"), saved);

    // Every entry matches the input except word/document.xml, which is rebuilt.
    let saved_parts = unzip(&saved);
    assert_eq!(
        original_parts.keys().collect::<Vec<_>>(),
        saved_parts.keys().collect::<Vec<_>>()
    );
    for (name, original_bytes) in &original_parts {
        if name != "word/document.xml" {
            assert_eq!(
                saved_parts.get(name).expect("same entry names"),
                original_bytes,
                "untouched part must be byte-identical: {name}"
            );
        }
    }
    assert_ne!(
        saved_parts.get("word/document.xml"),
        original_parts.get("word/document.xml")
    );

    let saved_xml = document_text(&saved);
    // Independent XML well-formedness check of the rebuilt document part.
    roxmltree::Document::parse(&saved_xml).expect("saved word/document.xml is well-formed XML");
    // Untouched paragraphs, headings' raw pPr/rPr and the final section survive
    // byte-for-byte inside the rebuilt document XML.
    let untouched_p2 = raw_element(&original_xml, "<w:p w14:paraId=\"1A2B3C4F\">", "</w:p>");
    assert!(
        saved_xml.contains(untouched_p2),
        "paragraph 2 must be raw-preserved"
    );
    let untouched_p5 = raw_element(
        &original_xml,
        "<w:p>\n      <w:r><w:rPr><w:u w:val=\"none\"/>",
        "</w:p>",
    );
    assert!(
        saved_xml.contains(untouched_p5),
        "paragraph 5 must be raw-preserved"
    );
    let section = raw_element(&original_xml, "<w:sectPr>", "</w:sectPr>");
    assert!(
        saved_xml.contains(section),
        "final w:sectPr must be raw-preserved"
    );
    // Paragraph 0's untouched first run (with leading/trailing spaces and rPr)
    // is byte-identical; its second run keeps its raw rPr while text changes.
    assert!(saved_xml
        .contains("<w:t xml:space=\"preserve\">  甲方（Party A）：星河科技有限公司  </w:t></w:r>"));
    assert!(saved_xml.contains("<w:rPr><w:i/><w:u w:val=\"single\"/></w:rPr><w:t xml:space=\"preserve\">Agreement — 协议</w:t></w:r>"));
    assert!(saved_xml.contains("w14:paraId=\"1A2B3C4D\""));
    assert!(saved_xml.contains("w:rsidR=\"00AA0001\""));
    assert!(saved_xml.contains("<w:rPr><w:lang w:val=\"en-US\" w:eastAsia=\"zh-CN\"/></w:rPr>"));
    // Escaping, tab and break are written as valid WordprocessingML.
    assert!(
        saved_xml.contains("双方同意于 2024 年 7 月 15 日前交付 “星河” Phase 2；</w:t><w:tab/>")
    );
    assert!(saved_xml
        .contains("签字：Party A &amp; Party B</w:t><w:br/><w:t xml:space=\"preserve\">  </w:t>"));

    // Reopen: text is editable and the intended text/styles are present.
    let reopened = editable(&saved);
    assert_eq!(reopened.paragraphs().expect("editable").len(), 6);
    assert_eq!(
        paragraph_texts(&reopened),
        vec![
            "  甲方（Party A）：星河科技有限公司  Agreement — 协议".to_string(),
            edited_p1.to_string(),
            ORIGINAL_P2.to_string(),
            String::new(),
            "English closing paragraph.".to_string(),
            "  \tIndented\nnext line ".to_string(),
        ]
    );
    let reopened_paragraphs = reopened.paragraphs().expect("editable");
    assert_eq!(reopened_paragraphs[0].style_id(), Some("ContractBody"));
    let reopened_label = reopened_paragraphs[0].runs()[0].style();
    assert!(reopened_label.bold);
    assert_eq!(reopened_label.color.as_deref(), Some("1F3864"));
    assert_eq!(reopened_label.size_half_points, Some(24));
    assert_eq!(reopened_label.fonts.east_asia.as_deref(), Some("SimSun"));
    assert_eq!(reopened_label.run_style.as_deref(), Some("ContractLabel"));
    let reopened_agreement = reopened_paragraphs[0].runs()[1].style();
    assert!(reopened_agreement.italic);
    assert!(reopened_agreement.underline);
    assert_eq!(reopened_paragraphs[1].style_id(), Some("ContractBody"));
    assert!(!reopened_paragraphs[2].runs()[0].style().bold);
    assert!(reopened_paragraphs[3].runs().is_empty());
    assert_eq!(
        reopened_paragraphs[5].runs()[0].style().color.as_deref(),
        Some("AA0000")
    );
    assert!(!reopened.is_modified());
    assert_eq!(reopened.save().expect("no-edit reopen save"), saved);
}

#[test]
fn colleague_opens_saved_copy_and_continues_editing() {
    let original = package_with_body(contract_body());
    let original_before = original.clone();
    let mut author = editable(&original);
    let author_text = "English closing paragraph — author.";
    author
        .set_paragraph_text(4, author_text)
        .expect("author replaces one-run closing paragraph");
    let authored = author.save().expect("author saves independent copy");
    assert_eq!(original, original_before);
    let authored_before = authored.clone();

    // Handoff: a fresh open/read of the first copy (colleague's view).
    let mut colleague = editable(&authored);
    assert_eq!(
        colleague.paragraphs().expect("editable")[4].text(),
        author_text
    );
    let colleague_p2 = "第二段（同事修订）：交付日期顺延至 2024 年 7 月 30 日。";
    colleague
        .set_run_text(2, 0, colleague_p2)
        .expect("colleague edits paragraph 2 run 0");
    let colleague_p5 = "  \tColleague indented\nnext line ";
    colleague
        .set_run_text(5, 0, colleague_p5)
        .expect("colleague edits whitespace run");
    let handed_back = colleague.save().expect("colleague saves second copy");
    assert_ne!(handed_back, authored);
    assert_eq!(
        authored, authored_before,
        "editing a copy must not change the author's copy"
    );
    assert_eq!(
        original, original_before,
        "editing a copy must not change the original"
    );

    let final_document = editable(&handed_back);
    assert_eq!(
        paragraph_texts(&final_document),
        vec![
            ORIGINAL_P0.to_string(),
            "The parties agree to cooperate on the “星河” project.".to_string(),
            colleague_p2.to_string(),
            String::new(),
            author_text.to_string(),
            colleague_p5.to_string(),
        ]
    );
    let paragraphs = final_document.paragraphs().expect("editable");
    assert!(!paragraphs[2].runs()[0].style().bold);
    assert_eq!(
        paragraphs[5].runs()[0].style().color.as_deref(),
        Some("AA0000")
    );
    assert!(!paragraphs[5].runs()[0].style().underline);
    assert_eq!(
        final_document.save().expect("no-edit final save"),
        handed_back
    );

    // The untouched original paragraph remains raw-identical across both saves.
    let original_xml = document_text(&original);
    let untouched_p0 = raw_element(
        &original_xml,
        "<w:p w14:paraId=\"1A2B3C4D\"",
        "<w:r><w:rPr><w:i/>",
    );
    assert!(document_text(&handed_back).contains(untouched_p0));
}

#[test]
fn paragraph_replacement_preserves_identical_styles_and_refuses_mixed_styles() {
    let body = r#"    <w:p><w:r><w:rPr><w:b/></w:rPr><w:t>One</w:t></w:r><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve"> Two</w:t></w:r></w:p>
    <w:p><w:r><w:rPr><w:b/></w:rPr><w:t>Bold</w:t></w:r><w:r><w:rPr><w:i/></w:rPr><w:t>Italic</w:t></w:r></w:p>
    <w:p/>"#;
    let input = package_with_body(body);
    let mut document = editable(&input);
    assert_eq!(
        paragraph_texts(&document),
        vec!["One Two", "BoldItalic", ""]
    );

    // Whole-paragraph replacement must not silently flatten mixed run styles.
    let mixed = document.set_paragraph_text(1, "不应写入");
    assert_eq!(mixed, Err(EditError::MixedRunStyles { paragraph: 1 }));
    assert_eq!(
        document.paragraphs().expect("editable")[1].text(),
        "BoldItalic"
    );
    assert!(!document.is_modified());
    assert_eq!(document.save().expect("failed edit changes nothing"), input);

    // Runs can be edited individually and keep their own formatting.
    document
        .set_run_text(1, 0, "Bold 修改")
        .expect("edit bold run");
    document
        .set_run_text(1, 1, "Italic 修改")
        .expect("edit italic run");
    assert_eq!(
        document.paragraphs().expect("editable")[1].text(),
        "Bold 修改Italic 修改"
    );

    // Identical raw rPr can be collapsed into one run with the same formatting.
    document
        .set_paragraph_text(0, "合并后的中文 & English")
        .expect("identical-styled runs collapse safely");
    let p0 = &document.paragraphs().expect("editable")[0];
    assert_eq!(p0.runs().len(), 1);
    assert!(p0.runs()[0].style().bold);

    // An empty self-closing paragraph can gain a new unstyled run.
    document
        .set_paragraph_text(2, " 新增中文 English  ")
        .expect("empty paragraph becomes editable");
    assert_eq!(document.paragraphs().expect("editable")[2].runs().len(), 1);

    let saved = document.save().expect("edited copy saves");
    let reopened = editable(&saved);
    assert_eq!(
        paragraph_texts(&reopened),
        vec![
            "合并后的中文 & English".to_string(),
            "Bold 修改Italic 修改".to_string(),
            " 新增中文 English  ".to_string(),
        ]
    );
    let paragraphs = reopened.paragraphs().expect("editable");
    assert!(paragraphs[0].runs()[0].style().bold);
    assert!(paragraphs[1].runs()[0].style().bold);
    assert!(!paragraphs[1].runs()[0].style().italic);
    assert!(paragraphs[1].runs()[1].style().italic);
    assert!(!paragraphs[1].runs()[1].style().bold);
    assert!(!paragraphs[2].runs()[0].style().bold);
    let saved_xml = document_text(&saved);
    assert!(saved_xml.contains(
        "<w:rPr><w:b/></w:rPr><w:t xml:space=\"preserve\">合并后的中文 &amp; English</w:t>"
    ));
    assert!(saved_xml.contains("<w:rPr><w:b/></w:rPr><w:t xml:space=\"preserve\">Bold 修改</w:t>"));
    assert!(
        saved_xml.contains("<w:rPr><w:i/></w:rPr><w:t xml:space=\"preserve\">Italic 修改</w:t>")
    );
}

#[test]
fn whitespace_xml_escaping_unicode_and_empty_paragraphs_roundtrip() {
    let input = package_with_body(contract_body());
    let input_before = input.clone();
    let original_xml = document_text(&input);
    let original_p4 = raw_element(
        &original_xml,
        "<w:p>\n      <w:r><w:t>English closing paragraph.</w:t></w:r>\n    </w:p>",
        "</w:p>",
    );
    let mut document = editable(&input);

    let rich = "  <甲方 & “乙方”> 😀\tTabbed\n换行  ";
    document
        .set_run_text(0, 0, rich)
        .expect("rich text in styled run");
    assert_eq!(
        document.paragraphs().expect("editable")[0].text(),
        format!("{rich}Agreement")
    );

    let p2_text = "  第一段：保留首尾空白并加入\t制表符\n换行  ";
    document
        .set_paragraph_text(2, p2_text)
        .expect("whitespace-only edge in single run");

    let p3_text = "  空段新增 English & 中文  ";
    document
        .set_paragraph_text(3, p3_text)
        .expect("empty paragraph gets text");

    let p5_text = "\tOnly whitespace\n  ";
    document
        .set_run_text(5, 0, p5_text)
        .expect("run becomes tabs and breaks");

    let saved = document.save().expect("edge edits save");
    assert_eq!(input, input_before);
    let saved_xml = document_text(&saved);
    assert!(saved_xml.contains("&lt;甲方 &amp; “乙方”&gt; 😀</w:t><w:tab/>"));
    assert!(saved_xml.contains("Tabbed</w:t><w:br/><w:t xml:space=\"preserve\">换行  </w:t>"));
    assert!(saved_xml.contains("<w:t xml:space=\"preserve\">  空段新增 English &amp; 中文  </w:t>"));
    assert!(!saved_xml.contains("<w:t xml:space=\"preserve\">\tOnly whitespace</w:t>"));
    assert!(saved_xml.contains("<w:tab/><w:t xml:space=\"preserve\">Only whitespace</w:t><w:br/><w:t xml:space=\"preserve\">  </w:t>"));
    assert!(
        saved_xml.contains(original_p4),
        "untouched paragraph 4 raw stays identical"
    );
    assert!(
        !saved_xml.contains("&amp;amp;"),
        "text is escaped exactly once"
    );

    let reopened = editable(&saved);
    assert_eq!(
        paragraph_texts(&reopened),
        vec![
            format!("{rich}Agreement"),
            "The parties agree to cooperate on the “星河” project.".to_string(),
            p2_text.to_string(),
            p3_text.to_string(),
            "English closing paragraph.".to_string(),
            p5_text.to_string(),
        ]
    );
    let paragraphs = reopened.paragraphs().expect("editable");
    let rich_style = paragraphs[0].runs()[0].style();
    assert!(rich_style.bold);
    assert_eq!(rich_style.run_style.as_deref(), Some("ContractLabel"));
    assert_eq!(rich_style.color.as_deref(), Some("1F3864"));
    assert_eq!(rich_style.size_half_points, Some(24));
    assert_eq!(rich_style.fonts.ascii.as_deref(), Some("Arial"));
    assert_eq!(rich_style.fonts.east_asia.as_deref(), Some("SimSun"));
    let p5_style = paragraphs[5].runs()[0].style();
    assert_eq!(p5_style.color.as_deref(), Some("AA0000"));
    assert!(!p5_style.underline);
    assert!(!paragraphs[3].runs()[0].style().bold);
    assert!(reopened.is_editable());
}

#[test]
fn invalid_edits_are_atomic_and_save_rejection_preserves_original_and_state() {
    let input = package_with_body(contract_body());
    let input_before = input.clone();
    let mut document = editable(&input);
    let before_texts = paragraph_texts(&document);

    assert_eq!(
        document.set_paragraph_text(99, "越界"),
        Err(EditError::ParagraphOutOfRange {
            index: 99,
            count: 6
        })
    );
    assert_eq!(
        document.set_run_text(0, 9, "越界"),
        Err(EditError::RunOutOfRange {
            paragraph: 0,
            index: 9,
            count: 2
        })
    );
    assert_eq!(
        document.set_run_text(0, 0, "bad\u{0000}text"),
        Err(EditError::InvalidXmlCharacter {
            character: '\u{0000}'
        })
    );
    assert_eq!(
        document.set_paragraph_text(1, "bad\u{000B}text"),
        Err(EditError::InvalidXmlCharacter {
            character: '\u{000B}'
        })
    );
    assert_eq!(
        document.set_paragraph_text(0, "扁平化"),
        Err(EditError::MixedRunStyles { paragraph: 0 })
    );
    assert_eq!(paragraph_texts(&document), before_texts);
    assert!(!document.is_modified());
    assert_eq!(
        document.save().expect("failed edits leave a no-op save"),
        input
    );
    assert_eq!(input, input_before);

    // Save rejection due to the rendered document XML limit: no output, no
    // change to the input, and the in-memory document remains usable.
    let original_doc_len = unzip(&input)
        .get("word/document.xml")
        .expect("document part")
        .len();
    let tight = Limits {
        max_document_xml_bytes: original_doc_len + 64,
        ..Limits::default()
    };
    let mut tight_document = Document::open_with_limits(&input, &tight).expect("within read limit");
    let oversized = "长".repeat(600);
    tight_document
        .set_paragraph_text(1, &oversized)
        .expect("in-memory edit fits no save limit yet");
    let rejected = tight_document.save();
    assert!(
        matches!(rejected, Err(SaveError::DocumentTooLarge { .. })),
        "expected a document-size save rejection, got {rejected:?}"
    );
    assert_eq!(
        input, input_before,
        "rejected save leaves input bytes untouched"
    );
    assert!(tight_document.is_modified());

    let original_p1 = "The parties agree to cooperate on the “星河” project.";
    tight_document
        .set_paragraph_text(1, original_p1)
        .expect("revert to a small edit");
    let saved = tight_document.save().expect("revert fits the tight limit");
    assert_eq!(
        editable(&saved).paragraphs().expect("editable")[1].text(),
        original_p1
    );
    assert_eq!(input, input_before);
}

#[test]
fn save_package_too_large_boundary_is_enforced_without_output() {
    let input = package_with_body(contract_body());
    let input_before = input.clone();
    let edit_text = pseudo_random_text(4096);

    let mut baseline = editable(&input);
    baseline
        .set_paragraph_text(1, &edit_text)
        .expect("baseline edit");
    let expected = baseline.save().expect("baseline save under default limits");
    assert!(
        expected.len() > input.len(),
        "incompressible edit must grow the saved package: input={} saved={}",
        input.len(),
        expected.len()
    );
    assert_eq!(input, input_before);

    // Exactly at the produced package size, opening and saving both succeed.
    let exact = Limits {
        max_package_bytes: expected.len(),
        ..Limits::default()
    };
    let mut at_limit =
        Document::open_with_limits(&input, &exact).expect("input fits the exact package limit");
    at_limit
        .set_paragraph_text(1, &edit_text)
        .expect("edit at exact package limit");
    let saved = at_limit.save().expect("save at exact package limit");
    assert_eq!(saved, expected);
    assert_eq!(saved.len(), exact.max_package_bytes);
    assert!(at_limit.is_modified());

    // One byte below the produced size rejects the save with no output.
    let below = Limits {
        max_package_bytes: expected.len() - 1,
        ..Limits::default()
    };
    let mut over_limit =
        Document::open_with_limits(&input, &below).expect("original input still fits below limit");
    over_limit
        .set_paragraph_text(1, &edit_text)
        .expect("edit before rejected save");
    let rejected = over_limit.save();
    assert_eq!(
        rejected,
        Err(SaveError::PackageTooLarge {
            bytes: expected.len(),
            limit: expected.len() - 1,
        })
    );
    assert_eq!(
        input, input_before,
        "rejected package-size save leaves input bytes untouched"
    );
    assert!(over_limit.is_modified());
}

#[test]
fn save_as_rejects_unreopenable_total_and_allows_retry_at_exact_limit() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let original = temp.path().join("source.docx");
    let copy = temp.path().join("copy.docx");
    let input = package_with_body(contract_body());
    fs::write(&original, &input).expect("write contract");

    let text = "合同 Agreement ".repeat(100);
    let mut baseline = editable(&input);
    baseline.set_paragraph_text(1, &text).expect("edit");
    let expected = baseline.save().expect("save under default limits");
    let limit: usize = unzip(&expected).values().map(Vec::len).sum();
    let limits = Limits {
        max_total_uncompressed_bytes: limit,
        ..Limits::default()
    };
    let mut author = Document::open_with_limits(&fs::read(&original).expect("read"), &limits)
        .expect("original fits");
    let longer = format!("x{text}");
    author.set_paragraph_text(1, &longer).expect("edit");
    assert_eq!(
        author.save_as_new_file(&copy),
        Err(SaveCopyError::Save(SaveError::TotalUncompressedTooLarge {
            bytes: limit as u64 + 1,
            limit: limit as u64,
        }))
    );
    assert!(!copy.exists());
    assert_eq!(fs::read(&original).expect("original intact"), input);
    assert_eq!(paragraph_texts(&author)[1], longer);

    author.set_paragraph_text(1, &text).expect("shorten");
    author.save_as_new_file(&copy).expect("retry at limit");
    let saved = fs::read(copy).expect("read copy");
    assert_eq!(saved, expected);
    let colleague = Document::open_with_limits(&saved, &limits).expect("reopen at limit");
    assert_eq!(paragraph_texts(&colleague)[1], text);
}

#[test]
fn save_as_new_file_refuses_overwrites_and_hands_off_independent_copies() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let original_path = temp.path().join("b01-original.docx");
    let existing_path = temp.path().join("b01-existing.docx");
    let authored_path = temp.path().join("b01-authored.docx");
    let handed_back_path = temp.path().join("b01-colleague.docx");
    let missing_parent_path = temp.path().join("missing-dir").join("b01.docx");

    let input = package_with_body(contract_body());
    fs::write(&original_path, &input).expect("write synthetic original");
    fs::write(&existing_path, b"keep this existing file").expect("write existing destination");

    let mut author = editable(&fs::read(&original_path).expect("read synthetic original"));
    let author_text = "English closing paragraph — author (save-as).";
    author
        .set_paragraph_text(4, author_text)
        .expect("author edit before save-as");

    // Saving over the original path is refused and the original file is untouched.
    let over_original = author.save_as_new_file(&original_path);
    assert_eq!(
        over_original,
        Err(SaveCopyError::DestinationExists(original_path.clone()))
    );
    assert_eq!(
        fs::read(&original_path).expect("original still present"),
        input
    );

    // Saving over any other existing file is refused and that file is untouched.
    let over_existing = author.save_as_new_file(&existing_path);
    assert_eq!(
        over_existing,
        Err(SaveCopyError::DestinationExists(existing_path.clone()))
    );
    assert_eq!(
        fs::read(&existing_path).expect("existing file still present"),
        b"keep this existing file"
    );

    // Save As to a fresh path succeeds and produces the exact bytes `save()` would.
    let expected_authored = author.save().expect("build expected authored bytes");
    let written = author
        .save_as_new_file(&authored_path)
        .expect("fresh authored destination");
    assert_eq!(written, expected_authored.len());
    let authored_bytes = fs::read(&authored_path).expect("read authored copy");
    assert_eq!(authored_bytes, expected_authored);
    assert_eq!(fs::read(&original_path).expect("original untouched"), input);

    // The colleague opens the saved copy from disk, edits, and may not overwrite it.
    let mut colleague = editable(&authored_bytes);
    assert_eq!(
        colleague.paragraphs().expect("editable")[4].text(),
        author_text
    );
    let colleague_text = "第二段（同事修订）：交付日期顺延至 2024 年 7 月 30 日。";
    colleague
        .set_run_text(2, 0, colleague_text)
        .expect("colleague edit");
    let over_authored = colleague.save_as_new_file(&authored_path);
    assert_eq!(
        over_authored,
        Err(SaveCopyError::DestinationExists(authored_path.clone()))
    );
    assert_eq!(
        fs::read(&authored_path).expect("authored copy untouched"),
        authored_bytes
    );
    colleague
        .save_as_new_file(&handed_back_path)
        .expect("colleague fresh destination");
    let handed_back = fs::read(&handed_back_path).expect("read handed-back copy");
    assert_ne!(handed_back, authored_bytes);
    let reopened = editable(&handed_back);
    assert_eq!(
        reopened.paragraphs().expect("editable")[4].text(),
        author_text
    );
    assert_eq!(
        reopened.paragraphs().expect("editable")[2].text(),
        colleague_text
    );

    // A write failure for a missing parent directory is reported without touching files.
    let failed = author.save_as_new_file(&missing_parent_path);
    assert!(
        matches!(failed, Err(SaveCopyError::Io { .. })),
        "got {failed:?}"
    );
    assert!(!missing_parent_path.exists());
    assert_eq!(fs::read(&original_path).expect("original untouched"), input);

    // A read-only document refuses Save As before creating a destination file.
    let read_only_body =
        "<w:p><w:tbl><w:tblPr/><w:tblGrid/><w:tr><w:tc><w:p><w:r><w:t>cell</w:t></w:r></w:p></w:tc></w:tr></w:tbl></w:p>";
    let read_only_input = package_with_body(read_only_body);
    let read_only_before = read_only_input.clone();
    let read_only_document =
        Document::open(&read_only_input).expect("table package opens read-only");
    assert!(!read_only_document.is_editable());
    let refused_path = temp.path().join("b01-readonly.docx");
    let refused = read_only_document.save_as_new_file(&refused_path);
    assert!(
        matches!(
            refused,
            Err(SaveCopyError::Save(SaveError::ReadOnly { .. }))
        ),
        "got {refused:?}"
    );
    assert!(!refused_path.exists());
    assert_eq!(read_only_input, read_only_before);
}

#[test]
fn saved_xml_keeps_the_document_head_and_tail_raw() {
    // A tiny structural check that generated paragraph XML is spliced only for
    // edited paragraphs: head before body content, untouched separators, the
    // trailing section and the closing tags are all the original text.
    let input = package_with_body(contract_body());
    let original = document_text(&input);
    let original_head = raw_element(&original, "<?xml", "<w:body>\n");
    let original_tail = raw_element(&original, "\n    <w:sectPr>", "</w:document>\n");
    let mut document = editable(&input);
    document
        .set_paragraph_text(4, "Edited closing paragraph.")
        .expect("edit middle paragraph");
    let saved = document_text(&document.save().expect("save"));
    assert!(saved.starts_with(original_head));
    assert!(saved.ends_with(original_tail));
}
