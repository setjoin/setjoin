//! Structural editing acceptance/boundary tests for the B01 (#993)
//! continuation slice: inserting and deleting paragraphs and runs, rewriting
//! mixed-format paragraphs, and authoring new run/paragraph formatting.
//!
//! Every package is a deterministic synthetic DOCX built by `support`; no real
//! document, network, database, credential or native Word process is involved.

mod support;

use std::collections::BTreeMap;
use std::fs;

use roxmltree::Document as XmlDocument;
use setjoin_office_docx::{
    Document, EditError, Limits, ParagraphFormat, RunDraft, RunFonts, RunStyle, SaveCopyError,
    SaveError,
};
use support::{
    contract_body, document_text, package_with_body, package_with_parts, paragraph_texts, unzip,
    WML,
};

const ORIGINAL_TEXTS: [&str; 6] = [
    "  甲方（Party A）：星河科技有限公司  Agreement",
    "The parties agree to cooperate on the “星河” project.",
    "第一段：交付日期为 2024 年 6 月 15 日。",
    "",
    "English closing paragraph.",
    "  \tIndented\nnext line ",
];

fn original_texts() -> Vec<String> {
    ORIGINAL_TEXTS.iter().map(|text| text.to_string()).collect()
}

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

fn raw_element<'a>(xml: &'a str, start_marker: &str, close: &str) -> &'a str {
    let start = xml.find(start_marker).expect("start marker exists");
    let end = xml[start..].find(close).expect("close marker exists") + start + close.len();
    &xml[start..end]
}

fn body_element_names(xml: &str) -> Vec<String> {
    let parsed = XmlDocument::parse(xml).expect("well-formed document XML");
    let body = parsed
        .root_element()
        .children()
        .find(|node| node.is_element() && node.tag_name().name() == "body")
        .expect("w:body exists");
    body.children()
        .filter(|node| node.is_element())
        .map(|node| node.tag_name().name().to_string())
        .collect()
}

fn assert_only_document_part_changed(original_parts: &BTreeMap<String, Vec<u8>>, saved: &[u8]) {
    let saved_parts = unzip(saved);
    assert_eq!(
        original_parts.keys().collect::<Vec<_>>(),
        saved_parts.keys().collect::<Vec<_>>()
    );
    for (name, original_bytes) in original_parts {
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
}

#[test]
fn insert_plain_paragraph_at_end_before_final_section_and_reopens() {
    let input = package_with_body(contract_body());
    let input_before = input.clone();
    let original_xml = document_text(&input);
    let original_parts = unzip(&input);
    let mut document = editable(&input);
    let new_text = "新增条款：交付地点为北京。";

    document
        .insert_paragraph(6, &[RunDraft::plain(new_text)], &ParagraphFormat::default())
        .expect("append after the last paragraph");
    assert!(document.is_modified());
    assert_eq!(input, input_before, "inserting must not modify input bytes");

    let mut expected_texts = original_texts();
    expected_texts.push(new_text.to_string());
    assert_eq!(paragraph_texts(&document), expected_texts);

    let saved = document.save().expect("inserted paragraph saves");
    assert_ne!(saved, input);
    assert_only_document_part_changed(&original_parts, &saved);

    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved document is well-formed");
    assert_eq!(
        body_element_names(&saved_xml),
        vec!["p", "p", "p", "p", "p", "p", "p", "sectPr"]
    );
    assert!(saved_xml.contains(&format!(
        "<w:p><w:r><w:t xml:space=\"preserve\">{new_text}</w:t></w:r></w:p>"
    )));
    // Untouched paragraphs and the final section keep their raw bytes; the new
    // paragraph is appended after the previous last paragraph and before the
    // section properties.
    let original_p0 = raw_element(&original_xml, "<w:p w14:paraId=\"1A2B3C4D\"", "</w:p>");
    let original_p5 = raw_element(
        &original_xml,
        "<w:p>\n      <w:r><w:rPr><w:u w:val=\"none\"/>",
        "</w:p>",
    );
    let section = raw_element(&original_xml, "<w:sectPr>", "</w:sectPr>");
    assert!(saved_xml.contains(original_p0));
    assert!(saved_xml.contains(original_p5));
    assert!(saved_xml.contains(section));
    let previous_last = saved_xml.find("next line ").expect("last original text");
    let inserted = saved_xml.find(new_text).expect("inserted text");
    let section_start = saved_xml.find("<w:sectPr>").expect("section start");
    assert!(
        previous_last < inserted,
        "new paragraph follows the old last paragraph"
    );
    assert!(
        inserted < section_start,
        "new paragraph stays before the final w:sectPr"
    );

    let reopened = editable(&saved);
    assert_eq!(paragraph_texts(&reopened), expected_texts);
    assert_eq!(reopened.save().expect("no-edit reopen save"), saved);
    let reopened_paragraphs = reopened.paragraphs().expect("editable");
    assert_eq!(reopened_paragraphs[6].runs().len(), 1);
    assert_eq!(reopened_paragraphs[6].style_id(), None);
    assert_eq!(
        reopened_paragraphs[0].runs()[0]
            .style()
            .run_style
            .as_deref(),
        Some("ContractLabel")
    );
}

#[test]
fn insert_styled_paragraph_renders_paragraph_and_run_formatting_then_reopens() {
    let input = package_with_body(contract_body());
    let original_xml = document_text(&input);
    let mut document = editable(&input);
    let style = RunStyle {
        run_style: Some("ContractLabel".to_string()),
        bold: true,
        italic: true,
        underline: true,
        strike: true,
        color: Some("1F3864".to_string()),
        size_half_points: Some(24),
        fonts: RunFonts {
            ascii: Some("Arial".to_string()),
            h_ansi: Some("Arial".to_string()),
            east_asia: Some("SimSun".to_string()),
            complex_script: Some("A&B \"CS\"".to_string()),
        },
    };
    let text = "第 X 条：<新增> & “引用” 😀\t签字\n换行 ";

    document
        .insert_paragraph(
            2,
            &[
                RunDraft::plain("前缀 "),
                RunDraft::styled(text, style.clone()),
            ],
            &ParagraphFormat::styled("ContractBody"),
        )
        .expect("insert a styled clause before paragraph 2");

    let paragraphs = document.paragraphs().expect("editable");
    assert_eq!(paragraphs.len(), 7);
    let inserted = &paragraphs[2];
    assert_eq!(inserted.style_id(), Some("ContractBody"));
    assert_eq!(inserted.runs().len(), 2);
    assert_eq!(inserted.runs()[0].style(), &RunStyle::default());
    assert_eq!(inserted.runs()[1].style(), &style);
    assert_eq!(inserted.text(), format!("前缀 {text}"));
    assert_eq!(paragraphs[3].text(), ORIGINAL_TEXTS[2]);

    let saved = document.save().expect("styled insertion saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved document is well-formed");
    assert_eq!(
        body_element_names(&saved_xml),
        vec!["p", "p", "p", "p", "p", "p", "p", "sectPr"]
    );
    assert!(
        saved_xml.contains(
            "<w:pPr><w:pStyle w:val=\"ContractBody\"/></w:pPr>\
             <w:r><w:t xml:space=\"preserve\">前缀 </w:t></w:r>\
             <w:r><w:rPr><w:rStyle w:val=\"ContractLabel\"/>\
             <w:rFonts w:ascii=\"Arial\" w:hAnsi=\"Arial\" w:eastAsia=\"SimSun\" w:cs=\"A&amp;B &quot;CS&quot;\"/>\
             <w:b/><w:i/><w:strike/><w:color w:val=\"1F3864\"/><w:sz w:val=\"24\"/><w:u w:val=\"single\"/></w:rPr>"
        ),
        "inserted paragraph XML is missing expected formatting: {saved_xml}"
    );
    assert!(saved_xml.contains(
        "第 X 条：&lt;新增&gt; &amp; “引用” 😀</w:t><w:tab/><w:t xml:space=\"preserve\">签字</w:t><w:br/><w:t xml:space=\"preserve\">换行 </w:t>"
    ));
    // Neighbours keep their raw XML, including the original paragraph 2.
    let original_p0 = raw_element(&original_xml, "<w:p w14:paraId=\"1A2B3C4D\"", "</w:p>");
    let original_p2 = raw_element(&original_xml, "<w:p w14:paraId=\"1A2B3C4F\">", "</w:p>");
    assert!(saved_xml.contains(original_p0));
    assert!(saved_xml.contains(original_p2));

    let reopened = editable(&saved);
    let reopened_paragraphs = reopened.paragraphs().expect("editable");
    assert_eq!(reopened_paragraphs.len(), 7);
    assert_eq!(reopened_paragraphs[2].style_id(), Some("ContractBody"));
    assert_eq!(reopened_paragraphs[2].runs()[1].style(), &style);
    assert_eq!(reopened_paragraphs[2].text(), format!("前缀 {text}"));
    assert_eq!(reopened_paragraphs[3].text(), ORIGINAL_TEXTS[2]);
    assert_eq!(reopened.save().expect("no-edit reopen save"), saved);
}

#[test]
fn insert_paragraph_handles_start_empty_self_closing_and_section_only_bodies() {
    // Insert before paragraph 0.
    let input = package_with_body(contract_body());
    let original_xml = document_text(&input);
    let mut document = editable(&input);
    document
        .insert_paragraph(0, &[RunDraft::plain("前言：")], &ParagraphFormat::default())
        .expect("insert before the first paragraph");
    let texts = paragraph_texts(&document);
    assert_eq!(texts.len(), 7);
    assert_eq!(texts[0], "前言：");
    assert_eq!(texts[1], ORIGINAL_TEXTS[0]);
    let saved = document.save().expect("prefixed insertion saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved document is well-formed");
    let original_p0 = raw_element(&original_xml, "<w:p w14:paraId=\"1A2B3C4D\"", "</w:p>");
    assert!(saved_xml.contains(original_p0));
    assert!(
        saved_xml.find("前言：").expect("new text") < saved_xml.find("1A2B3C4D").expect("old p0"),
        "new paragraph precedes the original first paragraph"
    );
    let reopened = editable(&saved);
    assert_eq!(paragraph_texts(&reopened)[0], "前言：");
    assert_eq!(paragraph_texts(&reopened)[1], ORIGINAL_TEXTS[0]);

    // A wrapped body with no block elements.
    let empty = package_with_body("");
    let mut document = editable(&empty);
    assert!(document.paragraphs().expect("editable").is_empty());
    document
        .insert_paragraph(0, &[RunDraft::plain("首段")], &ParagraphFormat::default())
        .expect("insert into an empty body");
    let saved = document.save().expect("empty-body insertion saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved document is well-formed");
    assert_eq!(body_element_names(&saved_xml), vec!["p"]);
    assert_eq!(
        editable(&saved).paragraphs().expect("editable")[0].text(),
        "首段"
    );

    // A self-closing <w:body/> must be opened before inserting a paragraph;
    // appending after `/>` would produce malformed XML.
    let self_closing_document = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
         <w:document xmlns:w=\"{WML}\">\n  <w:body/>\n</w:document>\n"
    );
    let self_closing = package_with_parts(
        contract_body(),
        &[("word/document.xml", self_closing_document.as_bytes())],
    );
    let mut document = editable(&self_closing);
    assert!(document.paragraphs().expect("editable").is_empty());
    assert_eq!(
        document.save().expect("unedited self-closing body"),
        self_closing,
        "opening a self-closing body changes nothing until it is edited"
    );
    document
        .insert_paragraph(
            0,
            &[RunDraft::plain("从空正文插入")],
            &ParagraphFormat::default(),
        )
        .expect("insert into a self-closing body");
    let saved = document.save().expect("self-closing body insertion saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved document is well-formed");
    assert_eq!(body_element_names(&saved_xml), vec!["p"]);
    assert!(!saved_xml.contains("<w:body/>"));
    assert!(saved_xml.contains("<w:body>") && saved_xml.contains("</w:body>"));
    assert_eq!(
        editable(&saved).paragraphs().expect("editable")[0].text(),
        "从空正文插入"
    );

    // A body that only holds final section properties still accepts text.
    let section_only =
        package_with_body("<w:sectPr><w:pgSz w:w=\"11906\" w:h=\"16838\"/></w:sectPr>");
    let mut document = editable(&section_only);
    assert!(document.paragraphs().expect("editable").is_empty());
    document
        .insert_paragraph(
            0,
            &[RunDraft::plain("有节无段")],
            &ParagraphFormat::default(),
        )
        .expect("insert before final section properties");
    let saved = document.save().expect("section-only insertion saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved document is well-formed");
    assert_eq!(body_element_names(&saved_xml), vec!["p", "sectPr"]);
    let reopened = editable(&saved);
    assert_eq!(paragraph_texts(&reopened), vec!["有节无段".to_string()]);
}

#[test]
fn delete_paragraph_handles_middle_first_and_last_edges_and_empties_without_touching_neighbours() {
    let input = package_with_body(contract_body());
    let original_xml = document_text(&input);
    let original_p0 = raw_element(&original_xml, "<w:p w14:paraId=\"1A2B3C4D\"", "</w:p>");
    let original_p1 = raw_element(&original_xml, "<w:p w14:paraId=\"1A2B3C4E\"", "</w:p>");
    let original_p4 = raw_element(
        &original_xml,
        "<w:p>\n      <w:r><w:t>English closing paragraph.</w:t></w:r>",
        "</w:p>",
    );
    let section = raw_element(&original_xml, "<w:sectPr>", "</w:sectPr>");

    // Delete a middle paragraph: the neighbours stay raw-identical and the
    // section remains the final body element.
    let mut document = editable(&input);
    document
        .delete_paragraph(2)
        .expect("delete the middle paragraph");
    assert!(document.is_modified());
    assert_eq!(
        paragraph_texts(&document),
        vec![
            ORIGINAL_TEXTS[0].to_string(),
            ORIGINAL_TEXTS[1].to_string(),
            String::new(),
            ORIGINAL_TEXTS[4].to_string(),
            ORIGINAL_TEXTS[5].to_string(),
        ]
    );
    let saved = document.save().expect("deletion saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved document is well-formed");
    assert_eq!(
        body_element_names(&saved_xml),
        vec!["p", "p", "p", "p", "p", "sectPr"]
    );
    assert!(!saved_xml.contains("第一段"));
    assert!(saved_xml.contains(original_p0));
    assert!(saved_xml.contains(original_p1));
    assert!(saved_xml.contains(original_p4));
    assert!(saved_xml.contains(section));
    let reopened = editable(&saved);
    assert_eq!(paragraph_texts(&reopened).len(), 5);
    assert_eq!(
        reopened.paragraphs().expect("editable")[1].style_id(),
        Some("ContractBody")
    );
    assert_eq!(reopened.save().expect("no-edit reopen save"), saved);

    // Delete the first paragraph.
    let mut document = editable(&input);
    document
        .delete_paragraph(0)
        .expect("delete first paragraph");
    let texts = paragraph_texts(&document);
    assert_eq!(texts.len(), 5);
    assert_eq!(texts[0], ORIGINAL_TEXTS[1]);
    let saved = document.save().expect("first deletion saves");
    assert!(document_text(&saved).contains(original_p1));
    assert_eq!(
        editable(&saved).paragraphs().expect("editable")[0].text(),
        ORIGINAL_TEXTS[1]
    );

    // Delete the last paragraph: the final w:sectPr stays final.
    let mut document = editable(&input);
    document.delete_paragraph(5).expect("delete last paragraph");
    let saved = document.save().expect("last deletion saves");
    let saved_xml = document_text(&saved);
    assert_eq!(
        body_element_names(&saved_xml),
        vec!["p", "p", "p", "p", "p", "sectPr"]
    );
    assert!(saved_xml.contains(section));
    assert_eq!(
        editable(&saved)
            .paragraphs()
            .expect("editable")
            .last()
            .expect("last paragraph")
            .text(),
        ORIGINAL_TEXTS[4]
    );

    // Delete every paragraph, leaving only the section, then insert one again.
    let mut document = editable(&input);
    for _ in 0..6 {
        document
            .delete_paragraph(0)
            .expect("delete remaining paragraph");
    }
    assert!(document.paragraphs().expect("editable").is_empty());
    let saved = document.save().expect("empty deletion saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved empty body is well-formed");
    assert_eq!(body_element_names(&saved_xml), vec!["sectPr"]);
    let mut reopened = editable(&saved);
    assert!(reopened.paragraphs().expect("editable").is_empty());
    reopened
        .insert_paragraph(
            0,
            &[RunDraft::plain("恢复一段")],
            &ParagraphFormat::default(),
        )
        .expect("insert after deleting every paragraph");
    let resaved = reopened.save().expect("rebuilt body saves");
    assert_eq!(
        paragraph_texts(&editable(&resaved)),
        vec!["恢复一段".to_string()]
    );
    assert_eq!(
        body_element_names(&document_text(&resaved)),
        vec!["p", "sectPr"]
    );
}

#[test]
fn insert_run_plain_styled_and_kept_keeps_sibling_runs_and_raw_properties() {
    let input = package_with_body(contract_body());
    let mut document = editable(&input);
    let label_style = document.paragraphs().expect("editable")[0].runs()[0]
        .style()
        .clone();
    let agreement_style = document.paragraphs().expect("editable")[0].runs()[1]
        .style()
        .clone();

    // Append a plain run after the two existing runs.
    document
        .insert_run(0, 2, &RunDraft::plain(" — 增补"))
        .expect("append plain run");
    assert_eq!(document.paragraphs().expect("editable")[0].runs().len(), 3);
    assert_eq!(
        document.paragraphs().expect("editable")[0].text(),
        "  甲方（Party A）：星河科技有限公司  Agreement — 增补"
    );
    let saved = document.save().expect("appended run saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved document is well-formed");
    assert!(saved_xml.contains(
        "<w:r><w:rPr><w:i/><w:u w:val=\"single\"/></w:rPr><w:t>Agreement</w:t></w:r>\
         <w:r><w:t xml:space=\"preserve\"> — 增补</w:t></w:r>"
    ));
    assert!(saved_xml.contains("<w:r w:rsidR=\"00AA0001\">"));
    let reopened = editable(&saved);
    let reopened_runs = reopened.paragraphs().expect("editable")[0].runs();
    assert_eq!(reopened_runs.len(), 3);
    assert_eq!(
        reopened_runs[0].text(),
        "  甲方（Party A）：星河科技有限公司  "
    );
    assert_eq!(reopened_runs[1].style(), &agreement_style);
    assert_eq!(reopened_runs[2].style(), &RunStyle::default());

    // Insert at the front while keeping a sibling's raw w:rPr, including the
    // unexposed w:szCs property.
    let mut document = editable(&input);
    document
        .insert_run(0, 0, &RunDraft::keep("【前缀】", 0))
        .expect("insert a kept run at the front");
    let paragraphs = document.paragraphs().expect("editable");
    assert_eq!(paragraphs[0].runs().len(), 3);
    assert_eq!(paragraphs[0].runs()[0].text(), "【前缀】");
    assert_eq!(paragraphs[0].runs()[0].style(), &label_style);
    assert_eq!(paragraphs[0].runs()[1].style(), &label_style);
    assert_eq!(
        paragraphs[0].runs()[1].text(),
        "  甲方（Party A）：星河科技有限公司  "
    );
    assert_eq!(paragraphs[0].runs()[2].style(), &agreement_style);
    let saved = document.save().expect("kept run saves");
    let saved_xml = document_text(&saved);
    assert_eq!(
        saved_xml.matches("<w:szCs w:val=\"24\"/>").count(),
        2,
        "kept run copies raw w:rPr including the unexposed w:szCs"
    );
    assert!(saved_xml.contains(
        "<w:r><w:rPr><w:rStyle w:val=\"ContractLabel\"/>\
         <w:rFonts w:ascii=\"Arial\" w:hAnsi=\"Arial\" w:eastAsia=\"SimSun\"/>\
         <w:b/><w:color w:val=\"1F3864\"/><w:sz w:val=\"24\"/><w:szCs w:val=\"24\"/></w:rPr>\
         <w:t xml:space=\"preserve\">【前缀】</w:t></w:r>"
    ));
    let reopened = editable(&saved);
    assert_eq!(
        reopened.paragraphs().expect("editable")[0].runs()[0].style(),
        &label_style
    );

    // Explicitly styled run in front of a plain single-run paragraph, and a
    // rich whitespace run in the empty paragraph.
    let mut document = editable(&input);
    let styled = RunStyle {
        bold: true,
        color: Some("AA0000".to_string()),
        ..RunStyle::default()
    };
    document
        .insert_run(4, 0, &RunDraft::styled("结尾：", styled.clone()))
        .expect("insert styled run");
    document
        .insert_run(3, 0, &RunDraft::plain("\t新增\n行"))
        .expect("insert rich run into the empty paragraph");
    let saved = document.save().expect("styled run edits save");
    let saved_xml = document_text(&saved);
    assert!(saved_xml.contains(
        "<w:p><w:r><w:rPr><w:b/><w:color w:val=\"AA0000\"/></w:rPr>\
         <w:t xml:space=\"preserve\">结尾：</w:t></w:r>\
         <w:r><w:t>English closing paragraph.</w:t></w:r></w:p>"
    ));
    assert!(saved_xml.contains(
        "<w:p><w:r><w:tab/><w:t xml:space=\"preserve\">新增</w:t>\
         <w:br/><w:t xml:space=\"preserve\">行</w:t></w:r></w:p>"
    ));
    let reopened = editable(&saved);
    let paragraphs = reopened.paragraphs().expect("editable");
    assert_eq!(paragraphs[3].text(), "\t新增\n行");
    assert_eq!(paragraphs[4].text(), "结尾：English closing paragraph.");
    assert_eq!(paragraphs[4].runs()[0].style(), &styled);
    assert_eq!(paragraphs[4].runs()[1].style(), &RunStyle::default());
    assert_eq!(paragraphs[4].runs()[1].text(), "English closing paragraph.");
}

#[test]
fn delete_run_preserves_other_runs_and_leaves_empty_paragraphs_editable() {
    let input = package_with_body(contract_body());

    // Delete the italic run from the mixed paragraph.
    let mut document = editable(&input);
    document.delete_run(0, 1).expect("delete the italic run");
    assert_eq!(document.paragraphs().expect("editable")[0].runs().len(), 1);
    assert_eq!(
        document.paragraphs().expect("editable")[0].text(),
        "  甲方（Party A）：星河科技有限公司  "
    );
    let saved = document.save().expect("run deletion saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved document is well-formed");
    assert!(!saved_xml.contains("Agreement"));
    assert!(
        saved_xml.contains("<w:r w:rsidR=\"00AA0001\"><w:rPr><w:rStyle w:val=\"ContractLabel\"/>")
    );
    let reopened = editable(&saved);
    let reopened_p0 = &reopened.paragraphs().expect("editable")[0];
    assert_eq!(reopened_p0.runs().len(), 1);
    assert!(reopened_p0.runs()[0].style().bold);
    assert_eq!(reopened_p0.text(), "  甲方（Party A）：星河科技有限公司  ");
    assert_eq!(reopened.save().expect("no-edit reopen save"), saved);

    // Delete the only run of paragraph 5: the paragraph stays editable.
    let mut document = editable(&input);
    document.delete_run(5, 0).expect("delete the only run");
    assert!(document.paragraphs().expect("editable")[5]
        .runs()
        .is_empty());
    assert_eq!(document.paragraphs().expect("editable")[5].text(), "");
    let saved = document.save().expect("empty run deletion saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved document is well-formed");
    assert!(saved_xml.contains("<w:p></w:p>"));
    let reopened = editable(&saved);
    assert!(reopened.paragraphs().expect("editable")[5]
        .runs()
        .is_empty());
    assert_eq!(
        reopened.paragraphs().expect("editable")[4].text(),
        ORIGINAL_TEXTS[4]
    );
    assert_eq!(
        reopened.paragraphs().expect("editable")[4].runs()[0].style(),
        &RunStyle::default()
    );
    // The legacy whole-paragraph text edit still works on a zero-run paragraph
    // produced by delete_run.
    let mut reopened = reopened;
    reopened
        .set_paragraph_text(5, "补回文字")
        .expect("set_paragraph_text fills a zero-run paragraph");
    let resaved = reopened.save().expect("refilled paragraph saves");
    let refilled = editable(&resaved);
    assert_eq!(
        refilled.paragraphs().expect("editable")[5].text(),
        "补回文字"
    );
    assert_eq!(refilled.paragraphs().expect("editable")[5].runs().len(), 1);

    // Delete a single run and write a styled replacement into the same paragraph.
    let mut document = editable(&input);
    document.delete_run(1, 0).expect("delete paragraph 1 run");
    document
        .insert_run(
            1,
            0,
            &RunDraft::styled(
                "重新写入",
                RunStyle {
                    italic: true,
                    ..RunStyle::default()
                },
            ),
        )
        .expect("insert replacement run");
    let saved = document.save().expect("replacement saves");
    let reopened = editable(&saved);
    let p1 = &reopened.paragraphs().expect("editable")[1];
    assert_eq!(p1.text(), "重新写入");
    assert!(p1.runs()[0].style().italic);
    assert_eq!(p1.style_id(), Some("ContractBody"));
}

#[test]
fn set_paragraph_runs_rewrites_mixed_paragraph_with_keep_plain_and_styled_runs() {
    let input = package_with_body(contract_body());
    let original_xml = document_text(&input);
    let mut document = editable(&input);
    let label_style = document.paragraphs().expect("editable")[0].runs()[0]
        .style()
        .clone();
    let agreement_style = document.paragraphs().expect("editable")[0].runs()[1]
        .style()
        .clone();
    let styled = RunStyle {
        bold: true,
        italic: true,
        color: Some("336699".to_string()),
        size_half_points: Some(28),
        ..RunStyle::default()
    };

    document
        .set_paragraph_runs(
            0,
            &[
                RunDraft::keep("新甲方：", 0),
                RunDraft::keep("新协议", 1),
                RunDraft::plain(" (plain)"),
                RunDraft::styled(" — 蓝色", styled.clone()),
            ],
        )
        .expect("rewrite the mixed-format paragraph");
    let paragraphs = document.paragraphs().expect("editable");
    assert_eq!(paragraphs[0].style_id(), Some("ContractBody"));
    assert_eq!(paragraphs[0].runs().len(), 4);
    assert_eq!(paragraphs[0].text(), "新甲方：新协议 (plain) — 蓝色");
    assert_eq!(paragraphs[0].runs()[0].style(), &label_style);
    assert_eq!(paragraphs[0].runs()[1].style(), &agreement_style);
    assert_eq!(paragraphs[0].runs()[2].style(), &RunStyle::default());
    assert_eq!(paragraphs[0].runs()[3].style(), &styled);

    let saved = document.save().expect("mixed-run rewrite saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved document is well-formed");
    let original_p0_ppr = raw_element(
        &original_xml,
        "<w:pPr><w:pStyle w:val=\"ContractBody\"/><w:jc w:val=\"both\"/><w:spacing",
        "</w:pPr>",
    );
    assert!(
        saved_xml.contains(original_p0_ppr),
        "paragraph properties stay raw-preserved"
    );
    assert!(saved_xml.contains(
        "<w:rPr><w:rStyle w:val=\"ContractLabel\"/>\
         <w:rFonts w:ascii=\"Arial\" w:hAnsi=\"Arial\" w:eastAsia=\"SimSun\"/>\
         <w:b/><w:color w:val=\"1F3864\"/><w:sz w:val=\"24\"/><w:szCs w:val=\"24\"/></w:rPr>\
         <w:t xml:space=\"preserve\">新甲方：</w:t>"
    ));
    assert!(saved_xml.contains(
        "<w:rPr><w:i/><w:u w:val=\"single\"/></w:rPr><w:t xml:space=\"preserve\">新协议</w:t>"
    ));
    assert!(saved_xml.contains("<w:r><w:t xml:space=\"preserve\"> (plain)</w:t></w:r>"));
    assert!(saved_xml.contains(
        "<w:rPr><w:b/><w:i/><w:color w:val=\"336699\"/><w:sz w:val=\"28\"/></w:rPr>\
         <w:t xml:space=\"preserve\"> — 蓝色</w:t>"
    ));
    let original_p1 = raw_element(&original_xml, "<w:p w14:paraId=\"1A2B3C4E\"", "</w:p>");
    assert!(
        saved_xml.contains(original_p1),
        "next paragraph raw-preserved"
    );
    let reopened = editable(&saved);
    assert_eq!(
        paragraph_texts(&reopened)[0],
        "新甲方：新协议 (plain) — 蓝色"
    );
    assert_eq!(
        reopened.paragraphs().expect("editable")[0].runs()[0].style(),
        &label_style
    );
    assert_eq!(
        reopened.paragraphs().expect("editable")[0].runs()[1].style(),
        &agreement_style
    );
    assert_eq!(
        reopened.paragraphs().expect("editable")[0].runs()[3].style(),
        &styled
    );

    // Clear a paragraph to zero runs, then rebuild it; the paragraph
    // properties and its editability survive both steps.
    let mut document = editable(&input);
    document
        .set_paragraph_runs(1, &[])
        .expect("clear the runs of paragraph 1");
    assert!(document.paragraphs().expect("editable")[1]
        .runs()
        .is_empty());
    assert_eq!(
        document.paragraphs().expect("editable")[1].style_id(),
        Some("ContractBody")
    );
    let cleared = document.save().expect("cleared paragraph saves");
    let mut reopened = editable(&cleared);
    assert!(reopened.paragraphs().expect("editable")[1]
        .runs()
        .is_empty());
    reopened
        .set_paragraph_runs(
            1,
            &[
                RunDraft::plain("重新填充"),
                RunDraft::styled(
                    "加粗",
                    RunStyle {
                        bold: true,
                        ..RunStyle::default()
                    },
                ),
            ],
        )
        .expect("rebuild paragraph 1");
    let rebuilt = reopened.save().expect("rebuilt paragraph saves");
    let rebuilt_document = editable(&rebuilt);
    assert_eq!(
        rebuilt_document.paragraphs().expect("editable")[1].text(),
        "重新填充加粗"
    );
    assert!(
        rebuilt_document.paragraphs().expect("editable")[1].runs()[1]
            .style()
            .bold
    );
    assert_eq!(
        rebuilt_document.paragraphs().expect("editable")[1].style_id(),
        Some("ContractBody")
    );

    // The same original run can be kept more than once.
    let mut document = editable(&input);
    document
        .set_paragraph_runs(2, &[RunDraft::keep("甲", 0), RunDraft::keep("乙", 0)])
        .expect("keep the same source run twice");
    let p2 = &document.paragraphs().expect("editable")[2];
    assert_eq!(p2.runs().len(), 2);
    assert_eq!(p2.runs()[0].style(), p2.runs()[1].style());
    assert!(!p2.runs()[0].style().bold);
    assert_eq!(p2.text(), "甲乙");
}

#[test]
fn structural_edits_validate_boundaries_and_styles_atomically() {
    let input = package_with_body(contract_body());
    let input_before = input.clone();
    let mut document = editable(&input);
    let before_texts = paragraph_texts(&document);
    let plain = RunDraft::plain("x");

    // Out-of-range indices: insertions allow `index == count`, deletions do not.
    assert_eq!(
        document.insert_paragraph(7, std::slice::from_ref(&plain), &ParagraphFormat::default()),
        Err(EditError::ParagraphInsertOutOfRange { index: 7, count: 6 })
    );
    assert_eq!(
        document.insert_run(9, 0, &plain),
        Err(EditError::ParagraphOutOfRange { index: 9, count: 6 })
    );
    assert_eq!(
        document.insert_run(0, 3, &plain),
        Err(EditError::RunInsertOutOfRange {
            paragraph: 0,
            index: 3,
            count: 2
        })
    );
    assert_eq!(
        document.delete_paragraph(6),
        Err(EditError::ParagraphOutOfRange { index: 6, count: 6 })
    );
    assert_eq!(
        document.delete_run(9, 0),
        Err(EditError::ParagraphOutOfRange { index: 9, count: 6 })
    );
    assert_eq!(
        document.delete_run(0, 2),
        Err(EditError::RunOutOfRange {
            paragraph: 0,
            index: 2,
            count: 2
        })
    );
    assert_eq!(
        document.set_paragraph_runs(6, &[]),
        Err(EditError::ParagraphOutOfRange { index: 6, count: 6 })
    );
    assert_eq!(
        document.insert_paragraph(0, &[RunDraft::keep("x", 0)], &ParagraphFormat::default()),
        Err(EditError::KeepRunOutOfRange {
            paragraph: None,
            index: 0,
            count: 0
        })
    );
    assert_eq!(
        document.insert_run(0, 1, &RunDraft::keep("x", 9)),
        Err(EditError::KeepRunOutOfRange {
            paragraph: Some(0),
            index: 9,
            count: 2
        })
    );
    assert_eq!(
        document.set_paragraph_runs(1, &[RunDraft::keep("x", 5)]),
        Err(EditError::KeepRunOutOfRange {
            paragraph: Some(1),
            index: 5,
            count: 1
        })
    );
    // A failing second draft must not apply the first valid draft.
    assert_eq!(
        document.set_paragraph_runs(1, &[RunDraft::plain("ok"), RunDraft::keep("x", 5)]),
        Err(EditError::KeepRunOutOfRange {
            paragraph: Some(1),
            index: 5,
            count: 1
        })
    );

    // Invalid XML characters remain atomic errors for every new edit path.
    assert_eq!(
        document.insert_paragraph(
            0,
            &[RunDraft::plain("bad\u{0000}")],
            &ParagraphFormat::default()
        ),
        Err(EditError::InvalidXmlCharacter {
            character: '\u{0000}'
        })
    );
    assert_eq!(
        document.insert_run(0, 0, &RunDraft::plain("bad\u{000B}")),
        Err(EditError::InvalidXmlCharacter {
            character: '\u{000B}'
        })
    );
    assert_eq!(
        document.set_paragraph_runs(1, &[RunDraft::plain("ok"), RunDraft::plain("bad\u{0001}")]),
        Err(EditError::InvalidXmlCharacter {
            character: '\u{0001}'
        })
    );

    // A new explicit w:rPr may only contain values that are valid
    // WordprocessingML attributes; otherwise the edit is refused atomically.
    let invalid_run_styles: &[(RunStyle, &str)] = &[
        (
            RunStyle {
                color: Some("red".to_string()),
                ..RunStyle::default()
            },
            "color",
        ),
        (
            RunStyle {
                color: Some("12345".to_string()),
                ..RunStyle::default()
            },
            "color",
        ),
        (
            RunStyle {
                color: Some("AUTO".to_string()),
                ..RunStyle::default()
            },
            "color",
        ),
        (
            RunStyle {
                size_half_points: Some(0),
                ..RunStyle::default()
            },
            "size_half_points",
        ),
        (
            RunStyle {
                size_half_points: Some(1639),
                ..RunStyle::default()
            },
            "size_half_points",
        ),
        (
            RunStyle {
                run_style: Some(String::new()),
                ..RunStyle::default()
            },
            "run_style",
        ),
        (
            RunStyle {
                run_style: Some("bad\tid".to_string()),
                ..RunStyle::default()
            },
            "run_style",
        ),
        (
            RunStyle {
                fonts: RunFonts {
                    ascii: Some(" ".to_string()),
                    ..RunFonts::default()
                },
                ..RunStyle::default()
            },
            "fonts.ascii",
        ),
        (
            RunStyle {
                fonts: RunFonts {
                    h_ansi: Some("Bad\nFont".to_string()),
                    ..RunFonts::default()
                },
                ..RunStyle::default()
            },
            "fonts.h_ansi",
        ),
        (
            RunStyle {
                fonts: RunFonts {
                    east_asia: Some("Bad\u{0000}".to_string()),
                    ..RunFonts::default()
                },
                ..RunStyle::default()
            },
            "fonts.east_asia",
        ),
        (
            RunStyle {
                fonts: RunFonts {
                    complex_script: Some(" Bad ".to_string()),
                    ..RunFonts::default()
                },
                ..RunStyle::default()
            },
            "fonts.complex_script",
        ),
    ];
    for (style, field) in invalid_run_styles {
        assert_eq!(
            document.insert_run(0, 0, &RunDraft::styled("x", style.clone())),
            Err(EditError::InvalidRunStyle { field }),
            "insert_run rejects invalid {field}"
        );
        assert_eq!(
            document.set_paragraph_runs(0, &[RunDraft::styled("x", style.clone())]),
            Err(EditError::InvalidRunStyle { field }),
            "set_paragraph_runs rejects invalid {field}"
        );
        assert_eq!(
            document.insert_paragraph(
                0,
                &[RunDraft::styled("x", style.clone())],
                &ParagraphFormat::default()
            ),
            Err(EditError::InvalidRunStyle { field }),
            "insert_paragraph rejects invalid {field}"
        );
    }
    for style_id in ["", " ", "bad\tid", " leading", "trailing "] {
        assert_eq!(
            document.insert_paragraph(
                0,
                &[RunDraft::plain("x")],
                &ParagraphFormat::styled(style_id)
            ),
            Err(EditError::InvalidParagraphStyle { field: "style_id" }),
            "rejects invalid paragraph style {style_id:?}"
        );
    }

    // Every rejected edit is atomic: model, modification flag, save bytes and
    // the original input are all unchanged.
    assert_eq!(paragraph_texts(&document), before_texts);
    assert!(!document.is_modified());
    assert_eq!(
        document.save().expect("failed edits leave a no-op save"),
        input
    );
    assert_eq!(input, input_before);

    // Valid boundary positions work: insert at count, then remove again.
    let mut document = editable(&input);
    document
        .insert_paragraph(6, &[RunDraft::plain("尾部")], &ParagraphFormat::default())
        .expect("insert at paragraph count");
    document
        .insert_run(0, 2, &RunDraft::plain("尾部 run"))
        .expect("insert at run count");
    document
        .delete_paragraph(6)
        .expect("delete appended paragraph");
    document.delete_run(0, 2).expect("delete appended run");
    assert_eq!(paragraph_texts(&document), before_texts);
    assert!(document.is_modified());
}

#[test]
fn explicit_run_style_color_auto_is_case_sensitive() {
    let input = package_with_body(contract_body());
    let auto_style = RunStyle {
        color: Some("auto".to_string()),
        ..RunStyle::default()
    };
    let mut document = editable(&input);
    document
        .set_paragraph_runs(1, &[RunDraft::styled("Auto color", auto_style)])
        .expect("lowercase auto is a valid ST_HexColorAuto value");
    let saved = document.save().expect("auto color saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved XML is well-formed");
    assert!(
        saved_xml.contains("<w:rPr><w:color w:val=\"auto\"/></w:rPr>"),
        "unexpected saved XML: {saved_xml}"
    );
    let reopened = editable(&saved);
    let run = &reopened.paragraphs().expect("editable")[1].runs()[0];
    assert_eq!(run.text(), "Auto color");
    assert_eq!(run.style().color.as_deref(), Some("auto"));

    let upper_style = RunStyle {
        color: Some("AUTO".to_string()),
        ..RunStyle::default()
    };
    let mut rejected = editable(&input);
    let error = rejected
        .set_paragraph_runs(1, &[RunDraft::styled("upper", upper_style.clone())])
        .expect_err("uppercase AUTO is not a valid ST_HexColorAuto value");
    assert_eq!(error, EditError::InvalidRunStyle { field: "color" });
    assert_eq!(
        rejected.insert_run(0, 0, &RunDraft::styled("upper", upper_style)),
        Err(EditError::InvalidRunStyle { field: "color" })
    );
    assert_eq!(paragraph_texts(&rejected), original_texts());
    assert!(!rejected.is_modified());
    assert_eq!(
        rejected.save().expect("failed edits leave a no-op save"),
        input
    );
}

#[test]
fn structural_edits_are_refused_for_read_only_documents_before_any_write() {
    let table = package_with_body(
        "<w:p><w:r><w:t>before</w:t></w:r></w:p>\
         <w:tbl><w:tblPr/><w:tblGrid/><w:tr><w:tc><w:p><w:r><w:t>cell</w:t></w:r></w:p></w:tc></w:tr></w:tbl>",
    );
    let header_body =
        format!("<w:hdr xmlns:w=\"{WML}\"><w:p><w:r><w:t>Header</w:t></w:r></w:p></w:hdr>");
    let header = package_with_parts(
        contract_body(),
        &[("word/header1.xml", header_body.as_bytes())],
    );
    let cases: &[(Vec<u8>, &str, &str)] = &[
        (table, "unsupported_element", "w:tbl"),
        (header, "unsupported_part", "word/header1.xml"),
    ];
    for (package, code, fragment) in cases {
        let before = package.clone();
        let mut document = Document::open(package).expect("valid package opens read-only");
        assert!(!document.is_editable());
        assert!(document.paragraphs().is_none());
        let reasons = document.read_only_reasons().to_vec();
        assert!(
            reasons
                .iter()
                .any(|reason| reason.code() == *code && reason.detail().contains(*fragment)),
            "expected {code} containing {fragment:?}, got {reasons:?}"
        );

        let plain = RunDraft::plain("must not apply");
        let styled = RunDraft::styled(
            "must not apply",
            RunStyle {
                bold: true,
                ..RunStyle::default()
            },
        );
        let results = [
            document.insert_paragraph(0, std::slice::from_ref(&plain), &ParagraphFormat::default()),
            document.insert_paragraph(
                0,
                std::slice::from_ref(&styled),
                &ParagraphFormat::styled("ContractBody"),
            ),
            document.delete_paragraph(0),
            document.insert_run(0, 0, &plain),
            document.insert_run(0, 0, &styled),
            document.delete_run(0, 0),
            document.set_paragraph_runs(0, std::slice::from_ref(&plain)),
            document.set_paragraph_runs(0, &[styled]),
        ];
        for result in results {
            assert!(
                matches!(result, Err(EditError::ReadOnly { ref reasons }) if !reasons.is_empty()),
                "read-only structural edit must fail before modifying anything, got {result:?}"
            );
        }
        assert!(!document.is_modified());
        assert_eq!(
            package, &before,
            "read-only operations must not touch input bytes"
        );
        assert!(matches!(
            document.save(),
            Err(SaveError::ReadOnly { ref reasons }) if !reasons.is_empty()
        ));
        let temp = tempfile::tempdir().expect("temporary directory");
        let destination = temp.path().join("b01-readonly-structural.docx");
        assert!(matches!(
            document.save_as_new_file(&destination),
            Err(SaveCopyError::Save(SaveError::ReadOnly { .. }))
        ));
        assert!(!destination.exists());
        assert_eq!(package, &before);
    }
}

#[test]
fn structural_save_rejection_leaves_input_untouched_and_is_reversible() {
    let input = package_with_body(contract_body());
    let input_before = input.clone();
    let original_len = unzip(&input)
        .get("word/document.xml")
        .expect("document part")
        .len();
    let tight = Limits {
        max_document_xml_bytes: original_len + 64,
        ..Limits::default()
    };
    let mut document = Document::open_with_limits(&input, &tight).expect("within read limit");
    let huge = "长".repeat(600);
    document
        .insert_paragraph(6, &[RunDraft::plain(&huge)], &ParagraphFormat::default())
        .expect("in-memory insert is not bounded by the save limit");
    let rejected = document.save();
    assert!(
        matches!(rejected, Err(SaveError::DocumentTooLarge { .. })),
        "expected a document-size save rejection, got {rejected:?}"
    );
    assert_eq!(
        input, input_before,
        "rejected structural save leaves input bytes untouched"
    );
    assert!(document.is_modified());

    document
        .delete_paragraph(6)
        .expect("delete the oversized paragraph");
    let saved = document.save().expect("reverted structure fits the limit");
    assert_eq!(
        document_text(&saved),
        document_text(&input),
        "inserting then deleting the same paragraph restores the document XML"
    );
    assert_eq!(input, input_before);
    let reopened = editable(&saved);
    assert_eq!(paragraph_texts(&reopened), original_texts());
    assert_eq!(reopened.paragraphs().expect("editable")[0].runs().len(), 2);
}

#[test]
fn structural_edits_save_as_new_file_never_overwrite_and_keep_the_original() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let original_path = temp.path().join("b01-contract.docx");
    let existing_path = temp.path().join("b01-existing.docx");
    let authored_path = temp.path().join("b01-structural.docx");
    let colleague_path = temp.path().join("b01-structural-colleague.docx");
    let input = package_with_body(contract_body());
    fs::write(&original_path, &input).expect("write synthetic original");
    fs::write(&existing_path, b"keep this existing file").expect("write existing destination");

    let mut document = editable(&fs::read(&original_path).expect("read synthetic original"));
    let new_clause = "新增条款：交付地点为北京。";
    document
        .insert_paragraph(
            6,
            &[RunDraft::styled(
                new_clause,
                RunStyle {
                    bold: true,
                    ..RunStyle::default()
                },
            )],
            &ParagraphFormat::styled("ContractBody"),
        )
        .expect("author inserts a clause");
    document
        .insert_run(0, 2, &RunDraft::plain(" — 作者增补"))
        .expect("author inserts a run");
    document
        .delete_paragraph(2)
        .expect("author deletes a clause");

    // Saving over the original or any other existing file is refused untouched.
    assert_eq!(
        document.save_as_new_file(&original_path),
        Err(SaveCopyError::DestinationExists(original_path.clone()))
    );
    assert_eq!(
        fs::read(&original_path).expect("original file remains"),
        input
    );
    assert_eq!(
        document.save_as_new_file(&existing_path),
        Err(SaveCopyError::DestinationExists(existing_path.clone()))
    );
    assert_eq!(
        fs::read(&existing_path).expect("existing file remains"),
        b"keep this existing file"
    );

    // Save As to a fresh path writes exactly `save()` bytes and preserves the original.
    let expected = document.save().expect("build expected bytes");
    let written = document
        .save_as_new_file(&authored_path)
        .expect("save structural copy to a fresh path");
    assert_eq!(written, expected.len());
    let authored_bytes = fs::read(&authored_path).expect("read authored copy");
    assert_eq!(authored_bytes, expected);
    assert_eq!(fs::read(&original_path).expect("original untouched"), input);

    let reopened = editable(&authored_bytes);
    assert_eq!(
        paragraph_texts(&reopened),
        vec![
            "  甲方（Party A）：星河科技有限公司  Agreement — 作者增补".to_string(),
            ORIGINAL_TEXTS[1].to_string(),
            String::new(),
            ORIGINAL_TEXTS[4].to_string(),
            ORIGINAL_TEXTS[5].to_string(),
            new_clause.to_string(),
        ]
    );
    let paragraphs = reopened.paragraphs().expect("editable");
    assert_eq!(paragraphs[0].runs().len(), 3);
    assert_eq!(paragraphs[0].runs()[2].style(), &RunStyle::default());
    assert!(paragraphs[5].runs()[0].style().bold);
    assert_eq!(paragraphs[5].style_id(), Some("ContractBody"));

    // The colleague reopens the copy, edits it, and still may not overwrite it.
    let authored_before = fs::read(&authored_path).expect("read authored copy");
    let mut colleague = editable(&authored_before);
    colleague
        .insert_paragraph(
            0,
            &[RunDraft::plain("同事新增前言")],
            &ParagraphFormat::default(),
        )
        .expect("colleague inserts a preface");
    assert_eq!(
        colleague.save_as_new_file(&authored_path),
        Err(SaveCopyError::DestinationExists(authored_path.clone()))
    );
    assert_eq!(
        fs::read(&authored_path).expect("authored copy untouched"),
        authored_before
    );
    colleague
        .save_as_new_file(&colleague_path)
        .expect("colleague writes a fresh copy");
    let handed_back = editable(&fs::read(&colleague_path).expect("read colleague copy"));
    assert_eq!(paragraph_texts(&handed_back)[0], "同事新增前言");
    assert_eq!(paragraph_texts(&handed_back)[6], new_clause);
    assert_eq!(
        fs::read(&original_path).expect("original untouched after handoff"),
        input
    );
}

#[test]
fn inter_paragraph_comments_are_not_duplicated_or_dropped_by_structure_edits() {
    let body = "<w:p><w:r><w:t>First</w:t></w:r></w:p><!-- keep once -->\n    <w:p><w:r><w:t>Second</w:t></w:r></w:p>";
    let input = package_with_body(body);
    let mut document = editable(&input);
    document
        .insert_paragraph(1, &[RunDraft::plain("Middle")], &ParagraphFormat::default())
        .expect("insert between commented paragraphs");
    let saved = document.save().expect("commented insertion saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved document is well-formed");
    assert_eq!(
        saved_xml.matches("<!-- keep once -->").count(),
        1,
        "inter-paragraph comment must not be duplicated onto the new paragraph"
    );
    let first = saved_xml.find("First").expect("first text");
    let middle = saved_xml.find("Middle").expect("middle text");
    let comment = saved_xml.find("<!-- keep once -->").expect("comment");
    let second = saved_xml.find("Second").expect("second text");
    assert!(first < middle && middle < comment && comment < second);
    let reopened = editable(&saved);
    assert_eq!(
        paragraph_texts(&reopened),
        vec![
            "First".to_string(),
            "Middle".to_string(),
            "Second".to_string()
        ]
    );

    // Deleting the paragraph after the comment must not drop the comment: the
    // separator is merged into the tail after the remaining paragraph.
    let mut document = editable(&input);
    document
        .delete_paragraph(1)
        .expect("delete the paragraph after the comment");
    let saved = document.save().expect("deletion with a comment saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved document is well-formed");
    assert_eq!(saved_xml.matches("<!-- keep once -->").count(), 1);
    assert!(
        saved_xml.find("First").expect("first text")
            < saved_xml.find("<!-- keep once -->").expect("comment")
    );
    assert_eq!(
        paragraph_texts(&editable(&saved)),
        vec!["First".to_string()]
    );

    // Deleting the paragraph before the comment keeps the comment before the
    // following paragraph.
    let mut document = editable(&input);
    document
        .delete_paragraph(0)
        .expect("delete the paragraph before the comment");
    let saved = document
        .save()
        .expect("leading deletion with a comment saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved document is well-formed");
    assert_eq!(saved_xml.matches("<!-- keep once -->").count(), 1);
    assert!(
        saved_xml.find("<!-- keep once -->").expect("comment")
            < saved_xml.find("Second").expect("second text")
    );
    assert_eq!(
        paragraph_texts(&editable(&saved)),
        vec!["Second".to_string()]
    );
}

#[test]
fn structural_edits_handle_custom_prefixes_and_default_namespace_with_prefix_attrs() {
    // Custom prefix for WordprocessingML: generated tags and attributes must
    // use that same prefix.
    let prefixed = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><wml:document xmlns:wml=\"{WML}\">\
         <wml:body><wml:p><wml:r><wml:t>base</wml:t></wml:r></wml:p></wml:body></wml:document>"
    );
    let package = package_with_parts("", &[("word/document.xml", prefixed.as_bytes())]);
    let mut document = editable(&package);
    document
        .insert_paragraph(
            1,
            &[RunDraft::styled(
                "x",
                RunStyle {
                    run_style: Some("Style \"A&B\"".to_string()),
                    bold: true,
                    ..RunStyle::default()
                },
            )],
            &ParagraphFormat::styled("Clause \"A&B\" 'Q'"),
        )
        .expect("insert styled paragraph into a wml:-prefixed document");
    document
        .insert_run(
            0,
            1,
            &RunDraft::styled(
                "!",
                RunStyle {
                    bold: true,
                    ..RunStyle::default()
                },
            ),
        )
        .expect("insert run into a wml:-prefixed document");
    let saved = document.save().expect("prefixed document saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved prefixed document is well-formed");
    assert!(saved_xml.contains(
        "<wml:p><wml:pPr><wml:pStyle wml:val=\"Clause &quot;A&amp;B&quot; &apos;Q&apos;\"/></wml:pPr>\
         <wml:r><wml:rPr><wml:rStyle wml:val=\"Style &quot;A&amp;B&quot;\"/><wml:b/></wml:rPr>\
         <wml:t xml:space=\"preserve\">x</wml:t></wml:r></wml:p>"
    ));
    assert!(saved_xml.contains(
        "<wml:p><wml:r><wml:t>base</wml:t></wml:r>\
         <wml:r><wml:rPr><wml:b/></wml:rPr><wml:t xml:space=\"preserve\">!</wml:t></wml:r></wml:p>"
    ));
    let reopened = editable(&saved);
    let paragraphs = reopened.paragraphs().expect("editable");
    assert_eq!(paragraphs[0].text(), "base!");
    assert_eq!(paragraphs[1].style_id(), Some("Clause \"A&B\" 'Q'"));
    assert_eq!(
        paragraphs[1].runs()[0].style().run_style.as_deref(),
        Some("Style \"A&B\"")
    );
    assert!(paragraphs[1].runs()[0].style().bold);

    // Default element namespace plus an explicit WML prefix for attributes:
    // generated elements use the in-scope prefix so w:val attributes stay
    // namespace-qualified.
    let default_namespace = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <document xmlns=\"{WML}\" xmlns:w=\"{WML}\"><body>\
         <p><pPr><pStyle w:val=\"ContractBody\"/></pPr><r><t>base</t></r></p>\
         </body></document>"
    );
    let package = package_with_parts("", &[("word/document.xml", default_namespace.as_bytes())]);
    let mut document = editable(&package);
    assert_eq!(
        document.paragraphs().expect("editable")[0].style_id(),
        Some("ContractBody")
    );
    document
        .insert_run(
            0,
            1,
            &RunDraft::styled(
                "!",
                RunStyle {
                    bold: true,
                    ..RunStyle::default()
                },
            ),
        )
        .expect("insert styled run into a default-namespace body");
    document
        .insert_paragraph(
            1,
            &[RunDraft::styled(
                "added",
                RunStyle {
                    italic: true,
                    ..RunStyle::default()
                },
            )],
            &ParagraphFormat::styled("ContractBody"),
        )
        .expect("insert styled paragraph into a default-namespace body");
    let saved = document.save().expect("default namespace body saves");
    let saved_xml = document_text(&saved);
    XmlDocument::parse(&saved_xml).expect("saved default-namespace document is well-formed");
    assert!(saved_xml.contains("<w:rPr><w:b/></w:rPr>"));
    assert!(
        saved_xml.contains(
            "<w:pPr><w:pStyle w:val=\"ContractBody\"/></w:pPr>\
             <w:r><w:rPr><w:i/></w:rPr><w:t xml:space=\"preserve\">added</w:t></w:r>"
        ),
        "unexpected default-namespace inserted paragraph: {saved_xml}"
    );
    let reopened = editable(&saved);
    let reopened_paragraphs = reopened.paragraphs().expect("editable");
    assert_eq!(reopened_paragraphs[0].text(), "base!");
    assert!(reopened_paragraphs[0].runs()[1].style().bold);
    assert_eq!(reopened_paragraphs[0].style_id(), Some("ContractBody"));
    assert_eq!(reopened_paragraphs[1].text(), "added");
    assert_eq!(reopened_paragraphs[1].style_id(), Some("ContractBody"));
    assert!(reopened_paragraphs[1].runs()[0].style().italic);
}
