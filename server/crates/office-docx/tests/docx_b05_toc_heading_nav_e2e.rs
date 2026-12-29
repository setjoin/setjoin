//! B05 (#1070) navigation and field limits on independent DOCX copies.
mod support;

use setjoin_office_docx::toc::{
    Engine, Error, Problem, MAX_ENTRIES, MAX_FIELDS, MAX_HEADINGS, MAX_INSTRUCTION_BYTES,
};
use support::{document_text, package_with_body, WML};

const BEGIN: &str = r#"<w:r><w:fldChar w:fldCharType="begin"/></w:r>"#;
const SEPARATE: &str = r#"<w:r><w:fldChar w:fldCharType="separate"/></w:r>"#;
const END: &str = r#"<w:r><w:fldChar w:fldCharType="end"/></w:r>"#;
const TITLE: &str =
    r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Intro</w:t></w:r></w:p>"#;

#[test]
fn field_selection_and_remapping_leave_the_full_outline_navigable() -> Result<(), Error> {
    let input = package_with_body(&format!(
        r#"{TITLE}
        <w:p><w:pPr><w:outlineLvl w:val="8"/></w:pPr><w:r><w:t>Detail</w:t></w:r></w:p>
        <w:p><w:pPr><w:pStyle w:val="Heading1"/><w:outlineLvl w:val="9"/></w:pPr>
            <w:r><w:t>Body</w:t></w:r></w:p>
        <w:p><w:pPr><w:pStyle w:val="Heading2"/></w:pPr><w:r><w:tab/></w:r></w:p>
        <w:p><w:pPr><w:sectPr/></w:pPr></w:p>
        <w:p><w:pPr><w:pStyle w:val="ContractBody"/></w:pPr>
            <w:r><w:t>Terms</w:t><w:tab/><w:t>&amp; Fees</w:t></w:r></w:p>
        <w:p><w:pPr><w:pStyle w:val="Heading9"/><w:outlineLvl w:val="1"/></w:pPr>
            <w:r><w:br w:type="page"/><w:t>Schedule</w:t></w:r></w:p>
        <w:sectPr><w:pgNumType w:start="17"/></w:sectPr>"#
    ));
    let mut engine = Engine::default();
    engine.custom_styles.insert("ContractBody".into(), 3);
    let before = engine.inspect(&input)?;
    assert_eq!(before.headings.len(), 4);
    assert!(before.headings.iter().all(|h| h.bookmark.is_none()));

    let copy = engine.insert(&input, r#"TOC \o "1-2" \u \h \t "Contract Body,9""#)?;
    let report = engine.inspect(&copy.docx)?;
    assert_eq!(report, copy.report);
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.fields.len(), 1);
    let field = &report.fields[0];
    assert_eq!(field.paragraphs, 0..3);
    assert_eq!(field.entries.len(), 3);
    assert_eq!(report.headings.len(), 4);
    for (index, (text, level, section, paragraph, page, number)) in [
        ("Intro", 1, 0, 3, 0, 1),
        ("Detail", 9, 0, 4, 0, 1),
        ("Terms & Fees", 3, 1, 8, 1, 17),
        ("Schedule", 2, 1, 9, 2, 18),
    ]
    .into_iter()
    .enumerate()
    {
        let heading = &report.headings[index];
        assert_eq!((heading.text.as_str(), heading.level), (text, level));
        assert_eq!((heading.page_index, heading.page_number), (page, number));
        assert_eq!(report.at(section, paragraph), Some(heading));
        assert_eq!(report.at(1 - section, paragraph), None);
        let target = heading.bookmark.as_deref().expect("installed bookmark");
        assert_eq!(report.by_bookmark(target), Some(heading));
    }
    for (row, (index, level)) in [(0, 1), (2, 9), (3, 2)].into_iter().enumerate() {
        let entry = &field.entries[row];
        let heading = &report.headings[index];
        assert_eq!(entry.paragraph, row);
        assert_eq!(entry.text, heading.text);
        assert_eq!(entry.level, Some(level));
        assert_eq!(entry.page_number, Some(heading.page_number));
        assert_eq!(entry.hyperlink, heading.bookmark);
        assert_eq!(entry.page_ref, heading.bookmark);
    }
    for paragraph in [0, 1, 2, 5, 6, 7, 10, usize::MAX] {
        assert_eq!(report.at(0, paragraph), None);
    }
    assert_eq!(report.at(usize::MAX, 3), None);
    let stable = engine.refresh(&copy.docx)?;
    assert_eq!(stable.passes, 1);
    assert_eq!(stable.docx, copy.docx);
    Ok(())
}

#[test]
fn nested_bookmark_end_cannot_validate_a_split_page_reference() -> Result<(), Error> {
    let misplaced = r#"<w:rPr><w:bookmarkEnd w:id="1"/></w:rPr>"#;
    let input = package_with_body(&format!(
        r#"<w:p><w:pPr><w:pStyle w:val="TOC1"/></w:pPr>
            {BEGIN}<w:r><w:instrText>TOC</w:instrText></w:r>{SEPARATE}
            <w:r><w:t>Intro</w:t><w:tab/></w:r>{BEGIN}
            <w:r><w:instrText> PAGEREF _Toc</w:instrText></w:r>
            <w:r><w:instrText>Intro</w:instrText></w:r>
            <w:r><w:instrText> \h </w:instrText></w:r>{SEPARATE}
            <w:r><w:t>1</w:t></w:r>{END}{END}</w:p>
        <w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
            <w:bookmarkStart w:id="1" w:name="_TocIntro"/>
            <w:r>{misplaced}<w:t>Intro</w:t></w:r></w:p>"#
    ));
    let engine = Engine::default();
    let before = engine.inspect(&input)?;
    assert_eq!(before.headings[0].bookmark, None);
    assert_eq!(before.diagnostics.len(), 1);
    let broken = &before.diagnostics[0];
    assert_eq!(broken.problem, Problem::BrokenTarget);
    assert_eq!(broken.target.as_deref(), Some("_TocIntro"));
    let original = document_text(&input);
    assert_eq!(Some(broken.byte), original.find("<w:instrText> PAGEREF"));

    let copy = engine.refresh(&input)?;
    assert_eq!(copy.input_diagnostics, before.diagnostics);
    assert!(document_text(&copy.docx).contains(misplaced));
    let report = engine.inspect(&copy.docx)?;
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.by_bookmark("_TocIntro"), None);
    assert_eq!(report.headings[0].bookmark.as_deref(), Some("_Toc2"));
    let entry = &report.fields[0].entries[0];
    assert_eq!(entry.page_ref, report.headings[0].bookmark);
    assert_eq!(engine.refresh(&copy.docx)?.docx, copy.docx);
    Ok(())
}

#[test]
fn renamed_and_deleted_headings_refresh_in_nested_namespace_scopes() -> Result<(), Error> {
    // The cached paragraphs restore w locally. Only a survives their replacement,
    // and the inner heading control shadows a in turn.
    let input = package_with_body(&format!(
        r#"<w:sdt xmlns:a="{WML}"><a:sdtContent xmlns:w="urn:outer">
          <w:p xmlns:w="{WML}"><w:pPr><w:pStyle w:val="TOC1"/></w:pPr>
            {BEGIN}<w:r><w:instrText>TOC \h</w:instrText></w:r>{SEPARATE}
            <w:hyperlink w:anchor="_TocKeep">
              <w:r><w:t>Old</w:t><w:tab/><w:t>1</w:t></w:r></w:hyperlink>
          </w:p>
          <w:p xmlns:w="{WML}"><w:pPr><w:pStyle w:val="TOC1"/></w:pPr>
            <w:hyperlink w:anchor="_Toc1">
              <w:r><w:t>Gone</w:t><w:tab/><w:t>1</w:t></w:r></w:hyperlink>
            {END}</w:p>
          <b:sdt xmlns:b="{WML}" xmlns:a="urn:inner"><b:sdtContent>
            <b:p><b:pPr><b:pStyle b:val="Heading1"/></b:pPr>
              <b:bookmarkStart b:id="7" b:name="_TocKeep"/>
              <b:r><b:t>New w:title &amp; notes</b:t></b:r><b:bookmarkEnd b:id="7"/></b:p>
            <b:p><b:pPr><b:pStyle b:val="Heading1"/></b:pPr><b:r><b:t>Replacement</b:t></b:r></b:p>
          </b:sdtContent></b:sdt>
        </a:sdtContent></w:sdt>"#
    ));
    let engine = Engine::default();
    let before = engine.inspect(&input)?;
    assert_eq!(before.diagnostics.len(), 2);
    let stale = &before.diagnostics[0];
    assert_eq!(stale.problem, Problem::StaleEntry);
    assert_eq!(stale.target.as_deref(), Some("_TocKeep"));
    let broken = &before.diagnostics[1];
    assert_eq!(broken.problem, Problem::BrokenTarget);
    assert_eq!(broken.target.as_deref(), Some("_Toc1"));
    let copy = engine.refresh(&input)?;
    assert_eq!(copy.input_diagnostics, before.diagnostics);
    let xml = document_text(&copy.docx);
    assert!(xml.contains(r#"<a:hyperlink a:anchor="_TocKeep">"#));
    assert!(xml.contains(r#"<b:bookmarkStart b:id="2" b:name="_Toc2"/>"#));
    let original_bindings = document_text(&input).matches("xmlns:").count();
    assert_eq!(xml.matches("xmlns:").count() + 2, original_bindings);
    assert!(!xml.contains("Gone"));
    let report = engine.inspect(&copy.docx)?;
    assert_eq!(report, copy.report);
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.by_bookmark("_Toc1"), None);
    let entries = &report.fields[0].entries;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].text, "New w:title & notes");
    assert_eq!(entries[1].text, "Replacement");
    for (entry, name) in entries.iter().zip(["_TocKeep", "_Toc2"]) {
        assert_eq!(entry.hyperlink.as_deref(), Some(name));
        assert_eq!(entry.page_ref, entry.hyperlink);
    }
    let stable = engine.refresh(&copy.docx)?;
    assert_eq!(stable.passes, 1);
    assert_eq!(stable.docx, copy.docx);
    Ok(())
}

#[test]
fn replacing_an_overlong_bookmark_cannot_revive_a_locked_page_reference() -> Result<(), Error> {
    let valid = format!("_Toc{}", "A".repeat(36));
    let overlong = format!("{valid}B");
    let locked = format!(
        r#"<w:p>{BEGIN}<w:r><w:instrText>TOC</w:instrText></w:r>{SEPARATE}
        <w:r><w:t>Deleted</w:t><w:tab/></w:r>
        <w:r><w:fldChar w:fldCharType="begin" w:fldLock="1"/></w:r>
        <w:r><w:instrText> PAGEREF _Toc1 </w:instrText></w:r>{SEPARATE}
        <w:r><w:t>5</w:t></w:r>{END}{END}</w:p>"#
    );
    let input = package_with_body(&format!(
        r#"{locked}
        <w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
            <w:bookmarkStart w:id="2" w:name="{valid}"/>
            <w:r><w:t>Keep</w:t></w:r><w:bookmarkEnd w:id="2"/></w:p>
        <w:p><w:pPr><w:pStyle w:val="Heading2"/></w:pPr>
            <w:bookmarkStart w:id="3" w:name="{overlong}"/>
            <w:r><w:t>Repair</w:t></w:r><w:bookmarkEnd w:id="3"/></w:p>"#
    ));
    let engine = Engine::default();
    let before = engine.inspect(&input)?;
    assert_eq!(before.headings.len(), 2);
    assert_eq!(before.headings[0].bookmark.as_deref(), Some(valid.as_str()));
    assert_eq!(before.headings[1].bookmark, None);
    let copy = engine.insert(&input, r"TOC \h")?;
    assert_eq!(copy.input_diagnostics, before.diagnostics);
    let xml = document_text(&copy.docx);
    assert!(xml.contains(&locked));
    let report = engine.inspect(&copy.docx)?;
    assert_eq!(report.fields.len(), 2);
    assert!(report.fields[1].locked);
    assert_eq!(report.diagnostics.len(), 2);
    assert_eq!(report.diagnostics[0].problem, Problem::Locked);
    let broken = &report.diagnostics[1];
    assert_eq!(broken.problem, Problem::BrokenTarget);
    assert_eq!((broken.field, broken.paragraph), (1, 2));
    assert_eq!(broken.target.as_deref(), Some("_Toc1"));
    assert!(xml[broken.byte..].starts_with("<w:instrText> PAGEREF _Toc1 "));
    assert_eq!(report.by_bookmark("_Toc1"), None);
    assert_eq!(report.by_bookmark(&overlong), None);
    let entries = &report.fields[0].entries;
    assert_eq!(entries.len(), 2);
    for (i, target) in [valid.as_str(), "_Toc4"].into_iter().enumerate() {
        assert_eq!(entries[i].hyperlink.as_deref(), Some(target));
        assert_eq!(entries[i].page_ref.as_deref(), Some(target));
        assert_eq!(report.by_bookmark(target), Some(&report.headings[i]));
    }
    assert_eq!(engine.refresh(&copy.docx)?.docx, copy.docx);
    Ok(())
}

#[test]
fn changing_a_custom_level_refreshes_the_entry_without_moving_its_target() -> Result<(), Error> {
    let style = "章".repeat(85) + "A"; // 256 UTF-8 bytes
    let input = package_with_body(&format!(
        r#"<w:p><w:pPr><w:pStyle w:val="{style}"/></w:pPr><w:r><w:t>Annex</w:t></w:r></w:p>"#
    ));
    let mut engine = Engine::default();
    engine
        .custom_styles
        .extend((0..255).map(|i| (format!("S{i}"), 1)));
    engine.custom_styles.insert(style.clone(), 9);
    let copy = engine.insert(&input, "TOC")?;
    let original = &copy.report.fields[0].entries[0];
    assert_eq!(original.level, Some(9));
    assert_eq!(original.hyperlink, None);
    let target = original.page_ref.as_deref().expect("page reference");

    engine.custom_styles.insert(style.clone(), 1);
    let updated = engine.refresh(&copy.docx)?;
    assert_eq!(updated.input_diagnostics.len(), 1);
    let stale = &updated.input_diagnostics[0];
    assert_eq!(stale.problem, Problem::StaleEntry);
    assert_eq!(stale.target.as_deref(), Some(target));
    let report = engine.inspect(&updated.docx)?;
    assert!(report.diagnostics.is_empty());
    let heading = report.at(0, 1).expect("remapped heading");
    assert_eq!(report.by_bookmark(target), Some(heading));
    assert_eq!(heading.level, 1);
    let entry = &report.fields[0].entries[0];
    assert_eq!(entry.level, Some(1));
    assert_eq!(entry.page_ref, original.page_ref);

    engine.custom_styles.insert("Extra".into(), 1);
    assert_eq!(
        engine.refresh(&copy.docx).unwrap_err(),
        Error::Limit("XML or style count")
    );
    engine.custom_styles.remove("Extra");
    engine.custom_styles.remove(&style);
    engine.custom_styles.insert(style + "B", 1);
    assert_eq!(engine.refresh(&copy.docx).unwrap_err(), Error::Instruction);
    Ok(())
}

#[test]
fn heading_budget_counts_only_nonempty_outline_paragraphs() -> Result<(), Error> {
    let engine = Engine::default();
    let mut body = TITLE.repeat(MAX_HEADINGS - 1);
    body.push_str(r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr></w:p>"#);
    body.push_str("<w:p><w:r><w:t>Body</w:t></w:r></w:p>");
    body.push_str(
        r#"<w:p><w:pPr><w:outlineLvl w:val="8"/></w:pPr><w:r><w:t>Last</w:t></w:r></w:p>"#,
    );
    let report = engine.inspect(&package_with_body(&body))?;
    assert_eq!(report.headings.len(), MAX_HEADINGS);
    let last = report.at(0, MAX_HEADINGS + 1).expect("last heading");
    assert_eq!((last.text.as_str(), last.level), ("Last", 9));
    body.push_str(TITLE);
    assert_eq!(
        engine.inspect(&package_with_body(&body)).unwrap_err(),
        Error::Limit("headings")
    );
    Ok(())
}

#[test]
fn field_count_and_split_instruction_limits_survive_refresh() -> Result<(), Error> {
    let engine = Engine::default();
    let prefix = r#"TOC \o "1-1""#;
    let switch = r" \h";
    let tail = " ".repeat(MAX_INSTRUCTION_BYTES - prefix.len() - switch.len()) + switch;
    let field = |suffix: &str| {
        format!(
            r#"<w:p>{BEGIN}<w:r><w:instrText>{prefix}</w:instrText></w:r>
            <w:r><w:instrText xml:space="preserve">{suffix}</w:instrText></w:r>{SEPARATE}{END}</w:p>"#
        )
    };
    let body = format!("{}{TITLE}", field(&tail).repeat(MAX_FIELDS));
    let copy = engine.refresh(&package_with_body(&body))?;
    let report = engine.inspect(&copy.docx)?;
    assert_eq!(report.fields.len(), MAX_FIELDS);
    let heading = report.at(0, MAX_FIELDS).expect("heading after all fields");
    let target = heading.bookmark.as_deref().expect("shared target");
    for (i, field) in report.fields.iter().enumerate() {
        assert_eq!(field.instruction.code.len(), MAX_INSTRUCTION_BYTES);
        assert_eq!(field.paragraphs, i..i + 1);
        assert_eq!(field.entries.len(), 1);
        assert_eq!(field.entries[0].hyperlink.as_deref(), Some(target));
    }
    assert_eq!(
        engine.insert(&copy.docx, "TOC").unwrap_err(),
        Error::Limit("fields")
    );
    let too_long = package_with_body(&field(&format!("{tail} ")));
    assert_eq!(
        engine.refresh(&too_long).unwrap_err(),
        Error::Limit("instruction")
    );
    Ok(())
}

#[test]
fn cached_entry_budget_is_shared_across_fields() -> Result<(), Error> {
    let engine = Engine::default();
    let field = |count| {
        let rows = "<w:p><w:r><w:t>Old</w:t></w:r></w:p>".repeat(count);
        format!(
            "<w:p>{BEGIN}<w:r><w:instrText>TOC</w:instrText></w:r>{SEPARATE}</w:p>{rows}<w:p>{END}</w:p>"
        )
    };
    let first = field(MAX_ENTRIES - 1);
    let input = package_with_body(&format!("{first}{}{TITLE}", field(1)));
    let report = engine.inspect(&input)?;
    assert_eq!(report.fields.len(), 2);
    assert_eq!(report.fields[0].entries.len(), MAX_ENTRIES - 1);
    assert_eq!(report.fields[1].entries.len(), 1);
    assert_eq!(report.diagnostics.len(), MAX_ENTRIES);
    assert_eq!(report.diagnostics[MAX_ENTRIES - 1].field, 1);
    assert_eq!(report.at(0, MAX_ENTRIES + 4).expect("source").text, "Intro");
    let over = package_with_body(&format!("{first}{}{TITLE}", field(2)));
    assert_eq!(engine.refresh(&over).unwrap_err(), Error::Limit("entries"));
    Ok(())
}
