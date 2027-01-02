//! B01 (#993) edit, independent save and reopen using synthetic DOCX packages.

mod support;

use std::fs;
use std::io::{Cursor, Read};

use setjoin_office_docx::{
    Document, EditError, Limits, OpenError, ReadOnlyReason, RunDraft, SaveCopyError, SaveError,
};
use support::{
    document_text, package_with_body, package_with_parts, paragraph_texts, wrap_document, WML,
};
use zip::ZipArchive;

fn open_clean(bytes: &[u8]) -> Document {
    let doc = Document::open(bytes).expect("open DOCX");
    assert!(doc.is_editable(), "{:?}", doc.read_only_reasons());
    assert!(doc.read_only_reasons().is_empty());
    assert!(!doc.is_modified());
    assert_eq!(doc.save().expect("unedited save"), bytes);
    doc
}

fn assert_copy(source: &[u8], saved: &[u8], expected_xml: &str) {
    assert_ne!(document_text(source), expected_xml);
    assert_eq!(document_text(saved), expected_xml);

    // Compare the compressed streams too. Inflating both copies would hide repacking.
    let mut before = ZipArchive::new(Cursor::new(source)).expect("source ZIP");
    let mut after = ZipArchive::new(Cursor::new(saved)).expect("saved ZIP");
    assert_eq!(before.len(), after.len());
    assert!(before.index_for_name("word/styles.xml").is_some());
    for index in 0..before.len() {
        let mut original = before.by_index_raw(index).expect("source entry");
        let name = original.name().expect("part name").into_owned();
        let mut copy = after.by_name_raw(name.as_bytes()).expect("matching entry");
        assert_eq!(copy.compression(), original.compression(), "{name}");
        assert_eq!(copy.last_modified(), original.last_modified(), "{name}");
        assert_eq!(copy.unix_mode(), original.unix_mode(), "{name}");
        if name != "word/document.xml" {
            assert_eq!(copy.crc32(), original.crc32(), "{name}");
            let mut old = Vec::new();
            let mut new = Vec::new();
            original.read_to_end(&mut old).expect("source stream");
            copy.read_to_end(&mut new).expect("saved stream");
            assert_eq!(new, old, "{name}");
        }
    }
}

#[test]
fn first_edit_and_followup_preserve_language_boundaries_and_untouched_parts() {
    const BODY: &str = concat!(
        r#"<w:p w14:paraId="1234ABCD"><w:pPr><w:pStyle w:val="ContractBody"/><w:keepNext/></w:pPr>"#,
        r#"<w:r><w:rPr><w:b/><w:lang w:val="zh-CN"/></w:rPr><w:t>阶段</w:t></w:r>"#,
        r#"<w:r w:rsidR="00AA0001"><w:rPr><w:b/><w:lang w:val="en-US"/></w:rPr><w:t>Draft</w:t></w:r></w:p>"#,
        "\n<!-- retain this separator -->\n",
        "<w:p><w:r><w:t>Terms</w:t><w:cr/><w:t>A &amp; B</w:t></w:r></w:p>\n",
        r#"<w:sectPr><w:pgSz w:w="11906" w:h="16838"/></w:sectPr>"#,
    );
    let input = package_with_body(BODY);
    let mut author = open_clean(&input);
    assert_eq!(paragraph_texts(&author), ["阶段Draft", "Terms\nA & B"]);
    let paragraph = &author.paragraphs().expect("body")[0];
    assert_eq!(paragraph.style_id(), Some("ContractBody"));
    let runs = paragraph.runs();
    assert_eq!(runs.len(), 2);
    assert!(runs[0].style().bold);
    // RunStyle omits w:lang. Equal summaries do not make these runs interchangeable.
    assert_eq!(runs[0].style(), runs[1].style());
    assert_eq!(
        author.set_paragraph_text(0, "flattened"),
        Err(EditError::MixedRunStyles { paragraph: 0 })
    );
    assert!(!author.is_modified());
    assert_eq!(author.save().expect("rejected edit"), input);

    author
        .set_run_text(0, 1, " R&D\t<review>\r\nv2\r ")
        .expect("edit only the English run");
    assert!(author.is_modified());
    let first = author.save().expect("author copy");
    let first_xml = wrap_document(BODY).replace(
        "<w:t>Draft</w:t>",
        concat!(
            r#"<w:t xml:space="preserve"> R&amp;D</w:t><w:tab/>"#,
            r#"<w:t xml:space="preserve">&lt;review&gt;</w:t><w:br/>"#,
            r#"<w:t xml:space="preserve">v2</w:t><w:br/><w:t xml:space="preserve"> </w:t>"#,
        ),
    );
    assert_copy(&input, &first, &first_xml);

    let mut reviewer = open_clean(&first);
    assert_eq!(
        paragraph_texts(&reviewer),
        ["阶段 R&D\t<review>\nv2\n ", "Terms\nA & B"]
    );
    reviewer
        .insert_run(0, 1, &RunDraft::keep("确认", 0))
        .expect("copy the Chinese run's full properties");
    let second = reviewer.save().expect("reviewed copy");
    let second_xml = first_xml.replace(
        r#"<w:r w:rsidR="00AA0001">"#,
        concat!(
            r#"<w:r><w:rPr><w:b/><w:lang w:val="zh-CN"/></w:rPr>"#,
            r#"<w:t xml:space="preserve">确认</w:t></w:r><w:r w:rsidR="00AA0001">"#,
        ),
    );
    assert_copy(&first, &second, &second_xml);
    let reopened = open_clean(&second);
    let paragraph = &reopened.paragraphs().expect("reviewed body")[0];
    assert_eq!(paragraph.style_id(), Some("ContractBody"));
    assert_eq!(paragraph.runs().len(), 3);
    assert!(paragraph.runs().iter().all(|run| run.style().bold));
    assert_eq!(paragraph.runs()[1].text(), "确认");
    assert_eq!(paragraph.runs()[2].text(), " R&D\t<review>\nv2\n ");
    assert_eq!(author.save().expect("independent author copy"), first);
}

#[test]
fn paragraph_replacement_respects_run_local_property_namespaces() {
    // The same property bytes mean Word language in one run and an opaque
    // extension in the other. Neither contributes to the RunStyle summary.
    let properties = r#"<w:rPr><w:b/><x:lang w:val="zh-CN"/></w:rPr>"#;
    let body = format!(
        "<w:p><w:r xmlns:x='{WML}'>{properties}<w:t>甲</w:t></w:r>\
         <w:r w:rsidR='00AA0001' xmlns:x='urn:extra'>{properties}<w:t>B</w:t></w:r></w:p>"
    );
    let input = package_with_body(&body);
    let mut doc = open_clean(&input);
    let runs = doc.paragraphs().expect("editable")[0].runs();
    assert_eq!(runs[0].style(), runs[1].style());
    assert_eq!(
        doc.set_paragraph_text(0, "合并"),
        Err(EditError::MixedRunStyles { paragraph: 0 })
    );
    assert!(!doc.is_modified());
    assert_eq!(doc.save().expect("unchanged"), input);

    doc.set_run_text(0, 1, "乙").expect("edit extension run");
    let saved = doc.save().expect("independent copy");
    let expected = wrap_document(&body).replace("<w:t>B", r#"<w:t xml:space="preserve">乙"#);
    assert_copy(&input, &saved, &expected);
    let reopened = open_clean(&saved);
    assert_eq!(paragraph_texts(&reopened), ["甲乙"]);
    assert_eq!(reopened.paragraphs().expect("body")[0].runs().len(), 2);

    // Different revision identifiers alone do not change the formatting.
    let matching = body.replace("urn:extra", WML);
    let mut doc = open_clean(&package_with_body(&matching));
    doc.set_paragraph_text(0, "甲乙")
        .expect("matching bindings");
    let reopened = open_clean(&doc.save().expect("collapsed copy"));
    let runs = reopened.paragraphs().expect("body")[0].runs();
    assert_eq!(runs.len(), 1);
    assert!(runs[0].style().bold);
    assert_eq!(runs[0].text(), "甲乙");
}

#[test]
fn empty_styled_paragraph_preserves_unicode_and_opaque_parts_on_reedit() {
    let ppr = r#"<w:pPr><w:pStyle w:val="ContractBody"/><w:keepNext/></w:pPr>"#;
    let body = format!("<w:p>{ppr}</w:p><w:p/>");
    let settings = format!(
        "<w:webSettings xmlns:w='{WML}' xmlns:x='urn:extra'>\
         <x:data>原文 &amp; 文書</x:data></w:webSettings>"
    );
    let input = package_with_parts(&body, &[("word/webSettings.xml", settings.as_bytes())]);
    let mut doc = open_clean(&input);
    assert!(doc.paragraphs().expect("body")[0].runs().is_empty());
    let text = "\u{3000}𠮷野家 e\u{301} 👩\u{200d}💻\u{a0}";
    doc.set_paragraph_text(0, text)
        .expect("fill empty paragraph");
    let first = doc.save().expect("first edit");
    let expected = wrap_document(&format!(
        r#"<w:p>{ppr}<w:r><w:t xml:space="preserve">{text}</w:t></w:r></w:p><w:p/>"#
    ));
    assert_copy(&input, &first, &expected);
    let mut reopened = open_clean(&first);
    assert_eq!(paragraph_texts(&reopened), [text, ""]);
    let paragraph = &reopened.paragraphs().expect("body")[0];
    assert_eq!(paragraph.style_id(), Some("ContractBody"));
    assert_eq!(paragraph.runs().len(), 1);

    reopened.set_run_text(0, 0, "").expect("clear run");
    let cleared = reopened.save().expect("empty run copy");
    assert_eq!(
        reopened.set_paragraph_text(0, "新\0文"),
        Err(EditError::InvalidXmlCharacter { character: '\0' })
    );
    assert!(reopened.is_modified());
    assert_eq!(reopened.save().expect("prior edit intact"), cleared);
    let expected = wrap_document(&format!("<w:p>{ppr}<w:r></w:r></w:p><w:p/>"));
    assert_copy(&first, &cleared, &expected);
    let cleared = open_clean(&cleared);
    let paragraphs = cleared.paragraphs().expect("body");
    assert_eq!(paragraphs[0].style_id(), Some("ContractBody"));
    assert_eq!(paragraphs[0].runs().len(), 1);
    assert_eq!(paragraphs[0].runs()[0].text(), "");
    assert!(paragraphs[1].runs().is_empty());
}

#[test]
fn escaped_xml_over_budget_leaves_no_file_and_can_be_retried_at_the_limit() {
    let body = r#"<w:p><w:r><w:t xml:space="preserve">draft</w:t></w:r></w:p>"#;
    let limit = wrap_document(body).len();
    let limits = Limits {
        max_document_xml_bytes: limit,
        ..Limits::default()
    };
    // Visibility resolution reads styles under the same per-part limit as
    // the body. Exercise both exact boundaries without changing the body.
    let mut styles = format!(
        r#"<w:styles xmlns:w="{WML}"><w:docDefaults><w:rPrDefault><w:rPr><w:vanish w:val="off"/></w:rPr></w:rPrDefault></w:docDefaults></w:styles>"#
    );
    styles.push_str(&" ".repeat(limit - styles.len()));
    let with_styles =
        |sheet: &str| package_with_parts(body, &[("word/styles.xml", sheet.as_bytes())]);
    let input = with_styles(&styles);
    assert_eq!(support::unzip(&input)["word/styles.xml"].len(), limit);
    styles.push(' ');
    assert_eq!(
        Document::open_with_limits(&with_styles(&styles), &limits).unwrap_err(),
        OpenError::PartTooLarge {
            part: "word/styles.xml".into(),
            bytes: limit + 1,
            limit,
        }
    );
    let dir = tempfile::tempdir().expect("copy directory");
    let source = dir.path().join("source.docx");
    let copy = dir.path().join("copy.docx");
    fs::write(&source, &input).expect("write original");
    let mut doc = Document::open_with_limits(&input, &limits).expect("source fits exactly");

    // The five bytes of "draft" fit. "&amp;x" takes six despite the shorter input.
    doc.set_paragraph_text(0, "&x").expect("edit");
    let oversize = SaveError::DocumentTooLarge {
        bytes: limit + 1,
        limit,
    };
    assert_eq!(doc.save(), Err(oversize.clone()));
    assert_eq!(
        doc.save_as_new_file(&copy),
        Err(SaveCopyError::Save(oversize))
    );
    assert!(!copy.exists());
    assert_eq!(
        doc.set_run_text(0, 0, "bad\0text"),
        Err(EditError::InvalidXmlCharacter { character: '\0' })
    );
    assert!(doc.is_modified());
    assert_eq!(paragraph_texts(&doc), ["&x"]);

    doc.set_paragraph_text(0, "&").expect("shorten by one byte");
    assert_eq!(
        doc.save_as_new_file(&source),
        Err(SaveCopyError::DestinationExists(source.clone()))
    );
    let written = doc.save_as_new_file(&copy).expect("save at limit");
    let saved = fs::read(&copy).expect("read copy");
    assert_eq!(written, saved.len());
    assert_eq!(document_text(&saved).len(), limit);
    assert_eq!(
        support::unzip(&saved)["word/styles.xml"],
        support::unzip(&input)["word/styles.xml"]
    );
    let reopened = Document::open_with_limits(&saved, &limits).expect("reopen at limit");
    assert_eq!(paragraph_texts(&reopened), ["&"]);
    doc.set_paragraph_text(0, "later").expect("another edit");
    assert_eq!(
        doc.save_as_new_file(&copy),
        Err(SaveCopyError::DestinationExists(copy.clone()))
    );
    assert_eq!(fs::read(source).expect("original intact"), input);
    assert_eq!(fs::read(copy).expect("first copy intact"), saved);
}

#[test]
fn unsupported_table_after_a_valid_paragraph_blocks_partial_edits_and_copies() {
    let input = package_with_body(concat!(
        "<w:p><w:r><w:t>Introduction</w:t></w:r></w:p>",
        "<w:tbl><w:tr><w:tc><w:p/></w:tc></w:tr></w:tbl>",
    ));
    let mut doc = Document::open(&input).expect("read-only DOCX");
    let reasons = vec![ReadOnlyReason::UnsupportedElement("w:body/w:tbl".into())];
    assert_eq!(doc.read_only_reasons(), reasons.as_slice());
    assert!(!doc.is_editable());
    assert!(doc.paragraphs().is_none());
    assert_eq!(
        doc.set_run_text(0, 0, "replacement"),
        Err(EditError::ReadOnly {
            reasons: reasons.clone(),
        })
    );
    assert!(!doc.is_modified());
    let refusal = SaveError::ReadOnly { reasons };
    assert_eq!(doc.save(), Err(refusal.clone()));
    let dir = tempfile::tempdir().expect("copy directory");
    let copy = dir.path().join("partial.docx");
    assert_eq!(
        doc.save_as_new_file(&copy),
        Err(SaveCopyError::Save(refusal))
    );
    assert!(!copy.exists());
}
