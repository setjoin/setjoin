//! Synthetic DOCX integration checks for #1070.
mod support;

use setjoin_office_docx::toc::*;
use support::{document_text, package_with_body, package_with_parts, unzip, WML};

const CODE: &str = r#" TOC \o "1-3" \h \z \u \t "Custom Title,2,SubTitle,3" "#;
const END: &str = r#"<w:r><w:fldChar w:fldCharType="end"/></w:r>"#;
const SEP: &str = r#"<w:r><w:fldChar w:fldCharType="separate"/></w:r>"#;
const BEGIN: &str = r#"<w:r><w:fldChar w:fldCharType="begin"/></w:r>"#;
const BREAK: &str = "<w:pageBreakBefore/>";
const SECTION: &str = r#"<w:sectPr><w:pgNumType w:start="17"/></w:sectPr>"#;

fn heading(style: &str, props: &str, title: &str) -> String {
    format!(
        r#"<w:p><w:pPr><w:pStyle w:val="{style}"/>{props}</w:pPr><w:r><w:t>{title}</w:t></w:r></w:p>"#
    )
}

fn field(lock: &str, result: &str) -> String {
    format!(
        r#"<w:p><w:r><w:fldChar w:fldCharType="begin" w:fldLock="{lock}" w:dirty="true"/></w:r><w:r><w:instrText> TO</w:instrText></w:r><w:r><w:instrText>C \o "1-9" \u \h </w:instrText></w:r>{SEP}{result}{END}</w:p>"#
    )
}

fn replace_xml(docx: &[u8], xml: &str) -> Vec<u8> {
    let mut parts = unzip(docx);
    parts.insert("word/document.xml".into(), xml.as_bytes().to_vec());
    support::build_parts(&parts.into_iter().collect::<Vec<_>>())
}

#[test]
fn edit_chapters_refresh_save_reopen_and_locate_deleted_target() {
    let engine = Engine::default();
    let locked = field(
        "true",
        r#"<w:hyperlink w:anchor="_Toc999"><w:r><w:t>Frozen</w:t><w:tab/><w:t>90</w:t></w:r></w:hyperlink>"#,
    );
    let input = package_with_body(&format!(
        "{}{}{}{}{}{}",
        locked,
        heading("Heading1", BREAK, "Opening"),
        heading("Heading2", BREAK, "Deleted"),
        heading("Heading2", BREAK, "Closing"),
        heading("SubTitle", "<w:sectPr/>", "Notes"),
        SECTION
    ));
    let first = engine.insert(&input, CODE).unwrap();
    let previous = &first.report.headings;
    assert_eq!(
        previous.iter().map(|h| h.page_number).collect::<Vec<_>>(),
        [2, 3, 4, 4]
    );
    let lost = previous[1].bookmark.as_deref().unwrap();
    let stable = previous[2].bookmark.as_deref().unwrap();

    // Simulate edits to the source paragraphs only, leaving old TOC results in place.
    let mut xml = document_text(&first.docx);
    let doc = roxmltree::Document::parse(&xml).unwrap();
    let paragraph = |i: usize| {
        doc.descendants()
            .filter(|n| n.has_tag_name((WML, "p")))
            .nth(previous[i].paragraph)
            .unwrap()
            .range()
    };
    let closing = paragraph(2);
    let deleted = paragraph(1);
    let replacement = xml[closing.clone()]
        .replace("Closing", "Final &amp; revised")
        .replace(BREAK, &format!(r#"{BREAK}<w:outlineLvl w:val="2"/>"#));
    xml.replace_range(closing, &replacement);
    let chapter = heading("Heading1", BREAK, "New chapter");
    let pages =
        r#"<w:p><w:r><w:t>More</w:t><w:br w:type="page"/><w:t>Content</w:t></w:r></w:p>"#.repeat(3);
    xml.replace_range(deleted, &format!("{chapter}{pages}"));
    let edited = replace_xml(&first.docx, &xml);
    let before = engine.inspect(&edited).unwrap();
    let d = before
        .diagnostics
        .iter()
        .find(|d| d.target.as_deref() == Some(lost))
        .unwrap();
    assert_eq!(
        (d.field, d.paragraph, &d.problem),
        (0, 1, &Problem::BrokenTarget)
    );
    assert!(xml[d.byte..].starts_with(&format!("<w:hyperlink w:anchor=\"{lost}\"")));
    assert!(before
        .diagnostics
        .iter()
        .any(|d| d.problem == Problem::StaleEntry && d.target.as_deref() == Some(stable)));
    assert_eq!(before.by_bookmark(lost), None);
    let result = engine.refresh(&edited).unwrap();
    assert_eq!(result.input_diagnostics, before.diagnostics);
    assert!(result.passes >= 2);
    let saved = document_text(&result.docx);
    assert!(saved.contains(&locked));
    assert!(!saved.contains("Deleted"));
    assert!(saved.contains("Final &amp; revised"));
    let reopened = engine.inspect(&result.docx).unwrap();
    assert_eq!(result.report, reopened);
    assert!(reopened.by_bookmark(lost).is_none());
    assert_eq!(reopened.by_bookmark(stable).unwrap().level, 3);
    assert!(reopened.fields[1].locked && reopened.fields[1].dirty);
    assert!(reopened.diagnostics.iter().all(|d| d.field == 1));
    assert!(reopened
        .diagnostics
        .iter()
        .any(|d| d.problem == Problem::Locked));
    let entries = &reopened.fields[0].entries;
    assert_eq!(entries.len(), 4);
    for (entry, (title, level, page)) in entries.iter().zip([
        ("Opening", 1, 2),
        ("New chapter", 1, 3),
        ("Final & revised", 3, 7),
        ("Notes", 3, 7),
    ]) {
        assert_eq!(
            (entry.text.as_str(), entry.level, entry.page_number),
            (title, Some(level), Some(page))
        );
        assert_eq!(entry.page_ref, entry.hyperlink);
        let h = reopened
            .by_bookmark(entry.hyperlink.as_deref().unwrap())
            .unwrap();
        assert_eq!(reopened.at(0, h.paragraph), Some(h));
        assert_eq!(
            (h.text.as_str(), h.page_number, h.page_index),
            (title, page, page as usize - 1)
        );
    }
    assert_eq!(engine.refresh(&result.docx).unwrap().docx, result.docx);
    assert_eq!(
        unzip(&input)["word/styles.xml"],
        unzip(&result.docx)["word/styles.xml"]
    );
}

#[test]
fn styles_ranges_sections_restarts_and_no_hyperlink_mode() {
    let mut engine = Engine::default();
    engine.custom_styles.insert("Manual".into(), 2);
    let styles = format!(
        r#"<w:styles xmlns:w="{WML}"><w:style w:type="paragraph" w:styleId="C"><w:name w:val="Custom Title"/></w:style><w:style w:type="paragraph" w:styleId="D"><w:pPr><w:outlineLvl w:val="1"/></w:pPr></w:style></w:styles>"#
    );
    let mut body = (1..=9)
        .map(|i| heading(&format!("Heading{i}"), "", &format!("Built-in {i}")))
        .collect::<String>();
    body += &heading("C", "<w:sectPr/>", "Chapter");
    body += &heading("D", "", "Styled");
    body += &heading("Manual", "", "Caller");
    body += &heading("Normal", r#"<w:outlineLvl w:val="0"/>"#, "Direct");
    body += &heading("Normal", r#"<w:outlineLvl w:val="9"/>"#, "Body");
    body += &heading("Heading1", "", " ");
    body += SECTION;
    let input = package_with_parts(&body, &[("word/styles.xml", styles.as_bytes())]);
    let result = engine.insert(&input, CODE).unwrap();
    let report = result.report;
    assert_eq!(report.headings.len(), 13);
    assert_eq!(report.headings[8].level, 9);
    assert_eq!(report.headings[9].section, 0);
    assert_eq!(
        (report.headings[10].section, report.headings[10].page_number),
        (1, 17)
    );
    let toc = &report.fields[0];
    assert!(
        toc.instruction.hyperlinks && toc.instruction.hide_in_web && toc.instruction.use_outline
    );
    assert_eq!(toc.instruction.range, Some((1, 3)));
    assert!(!toc.dirty);
    assert_eq!(
        toc.entries
            .iter()
            .map(|e| e.level.unwrap())
            .collect::<Vec<_>>(),
        [1, 2, 3, 2, 2, 2, 1]
    );
    assert!(report.diagnostics.is_empty());
    let only = engine
        .insert(&result.docx, r#"toc \T "Custom Title,8""#)
        .unwrap();
    let items = &only.report.fields[0].entries;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].level, Some(8));
    assert_eq!(items[0].hyperlink, None);
    assert!(items[0].page_ref.is_some());
    assert!(only.report.diagnostics.is_empty());
}

#[test]
fn toc_growth_changes_layout_until_the_cache_matches_the_saved_pages() {
    let engine = Engine::default();
    let mut body = heading("Heading1", "", "Repeated").repeat(120);
    body += r#"<w:sectPr><w:pgSz w:w="4800" w:h="3600" w:orient="landscape"/><w:pgMar w:top="100" w:right="100" w:bottom="100" w:left="100"/></w:sectPr>"#;
    let input = package_with_body(&body);
    let result = engine.insert(&input, CODE).unwrap();
    assert!(result.passes >= 3);
    let report = engine.inspect(&result.docx).unwrap();
    assert_eq!(report.headings.len(), 120);
    assert!(report.headings[0].page_number > 5);
    assert_eq!(report.fields[0].entries.len(), 120);
    for (i, (entry, h)) in report.fields[0]
        .entries
        .iter()
        .zip(&report.headings)
        .enumerate()
    {
        assert_eq!(entry.page_number, Some(h.page_number));
        assert_eq!(h.bookmark, Some(format!("_Toc{}", i + 1)));
        assert_eq!(entry.hyperlink, h.bookmark);
    }
    assert_eq!(result.docx, engine.insert(&input, CODE).unwrap().docx);
}

#[test]
fn long_toc_shares_a_prefix_when_default_namespace_fallback_is_taken() -> Result<(), Error> {
    // The default namespace covers elements. Only the style attributes have
    // a local Word prefix, and two other prefixes already have owners.
    let rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let chapter = format!(
        "<p><pPr><pStyle xmlns:s='{WML}' s:val='Heading1'/></pPr><r><t>Chapter</t></r></p>"
    );
    let chapters = chapter
        .repeat(120)
        .replacen("<p>", "<p xmlns:wToc1='urn:chapter'>", 1);
    let xml = format!(
        "<document xmlns='{WML}'><body xmlns:wToc='urn:body'>{chapters}\
         <w:sectPr xmlns:w='{WML}' xmlns:r='{rel}'>\
         <w:headerReference w:type='default' r:id='top'/></w:sectPr></body></document>"
    );
    let header = format!("<w:hdr xmlns:w='{WML}'><w:p/></w:hdr>");
    let links = support::document_rels().replace(
        "</Relationships>",
        &format!(
            "<Relationship Id='top' Type='{rel}/header' Target='header1.xml'/></Relationships>"
        ),
    );
    let types = support::content_types().replace(
        "</Types>",
        "<Override PartName='/word/header1.xml' \
         ContentType='application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml'/>\
         </Types>",
    );
    let input = package_with_parts(
        "",
        &[
            ("word/document.xml", xml.as_bytes()),
            ("word/header1.xml", header.as_bytes()),
            ("word/_rels/document.xml.rels", links.as_bytes()),
            ("[Content_Types].xml", types.as_bytes()),
        ],
    );
    let engine = Engine::default();
    assert_eq!(engine.inspect(&input)?.headings.len(), 120);
    let copy = engine.insert(&input, CODE)?;
    let saved = document_text(&copy.docx);
    assert!(saved.contains("xmlns:wToc='urn:body'"));
    assert!(saved.contains("xmlns:wToc1='urn:chapter'"));
    let original_count = xml.matches("xmlns").count();
    assert_eq!(saved.matches("xmlns").count(), original_count + 1);
    let report = engine.inspect(&copy.docx)?;
    assert_eq!(report.headings.len(), 120);
    assert_eq!(report.fields[0].entries.len(), 120);
    for (entry, heading) in report.fields[0].entries.iter().zip(&report.headings) {
        assert!(heading.bookmark.is_some());
        assert_eq!(entry.hyperlink, heading.bookmark);
    }
    assert_eq!(engine.refresh(&copy.docx)?.docx, copy.docx);
    assert_eq!(document_text(&input), xml);
    Ok(())
}

#[test]
fn locks_nested_fields_missing_conflicting_and_duplicate_targets() {
    let engine = Engine::default();
    for lock in ["1", "true", "on"] {
        let raw = field(lock, "<w:r><w:t>Cached</w:t></w:r>");
        let input = package_with_body(&format!(
            "<w:sdt><w:sdtContent>{raw}</w:sdtContent></w:sdt>"
        ));
        let result = engine.refresh(&input).unwrap();
        assert_eq!(result.docx, input);
        assert_eq!(result.report.diagnostics[1].problem, Problem::MissingTarget);
    }
    let nested = BEGIN.replace("begin\"", "begin\" w:fldLock=\"1\"");
    let title = format!(
        r#"<w:hyperlink w:anchor="_Toc1"><w:r><w:t>A</w:t><w:tab/></w:r>{nested}<w:r><w:instrText> PAGEREF _Toc2 </w:instrText></w:r>{SEP}<w:r><w:t>1</w:t></w:r>{END}</w:hyperlink>"#
    );
    let frozen = field("0", &title);
    let duplicate = r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:bookmarkStart w:id="3" w:name="_Toc3"/><w:r><w:t>A</w:t></w:r><w:bookmarkEnd w:id="3"/></w:p>"#;
    let input = package_with_body(&format!("{frozen}{duplicate}{duplicate}"));
    let result = engine.refresh(&input).unwrap();
    assert!(document_text(&result.docx).contains(&frozen));
    let lock = &result.report.diagnostics[0];
    assert_eq!(lock.problem, Problem::Locked);
    assert!(document_text(&result.docx)[lock.byte..]
        .starts_with(r#"<w:fldChar w:fldCharType="begin" w:fldLock="1""#));
    assert_eq!(
        result.report.diagnostics[1].problem,
        Problem::ConflictingTargets
    );
    assert_eq!(result.report.headings[0].bookmark.as_deref(), Some("_Toc4"));
    assert_eq!(result.report.headings[1].bookmark.as_deref(), Some("_Toc5"));
}

#[test]
fn invalid_instruction_ranges_structure_and_layout_are_atomic_errors() {
    let mut engine = Engine::default();
    for code in [
        r#"TOC \o "3-1""#,
        r#"TOC \o "1-10""#,
        r#"TOC \o 1"#,
        r#"TOC \t "a,2,b""#,
        r#"TOC \t "a,0""#,
        r#"TOC \t "a,1,a,2""#,
        r#"TOC \t "a,1"#,
        "TOC \\x",
        "REF",
    ] {
        assert_eq!(Instruction::parse(code), Err(Error::Instruction));
    }
    let huge = "a".repeat(MAX_INSTRUCTION_BYTES + 1);
    assert!(matches!(Instruction::parse(&huge), Err(Error::Limit(_))));
    for bad in [
        "<w:tbl/>".to_owned(),
        "<w:sectPr/><w:p/>".to_owned(),
        format!("<w:p>{BEGIN}</w:p>"),
        format!("<w:p>{END}</w:p>"),
        format!("<w:p>{BEGIN}<w:r><w:instrText>{huge}</w:instrText></w:r>{END}</w:p>"),
        format!("<w:p>{BEGIN}{SEP}{BEGIN}{BEGIN}</w:p>"),
        format!("<w:p>{BEGIN}<w:r><w:t>Outside</w:t></w:r>{END}</w:p>"),
        field("0", "").replace("</w:p>", "<w:r><w:t>After</w:t></w:r></w:p>"),
        heading("Heading1", r#"<w:outlineLvl w:val="10"/>"#, "Bad"),
        r#"<w:sectPr><w:type w:val="continuous"/></w:sectPr>"#.into(),
        r#"<w:sectPr><w:pgNumType w:fmt="upperRoman"/></w:sectPr>"#.into(),
        format!(
            "{}{}",
            "<w:sdt><w:sdtContent>".repeat(33),
            "</w:sdtContent></w:sdt>".repeat(33)
        ),
        field("0", "").repeat(MAX_FIELDS + 1),
    ] {
        let bytes = package_with_body(&bad);
        assert!(engine.refresh(&bytes).is_err(), "{bad}");
        assert_eq!(document_text(&bytes), support::wrap_document(&bad));
    }
    let protected = support::settings_xml("<w:writeProtection/>");
    let bytes = package_with_parts("", &[("word/settings.xml", protected.as_bytes())]);
    assert!(matches!(engine.refresh(&bytes), Err(Error::ReadOnly(_))));
    let bytes = package_with_body(&heading("Heading1", "", "A"));
    engine.layout.default_tab_stop_twips = 0;
    assert!(matches!(engine.insert(&bytes, CODE), Err(Error::Layout(_))));
    engine.custom_styles.insert("A".into(), 10);
    assert_eq!(engine.inspect(&bytes), Err(Error::Instruction));
}

#[test]
fn bounds_for_headings_entries_and_xml() {
    let engine = Engine::default();
    let heading = heading("Heading1", "", "A");
    assert_eq!(
        engine.inspect(&package_with_body(&heading.repeat(MAX_HEADINGS + 1))),
        Err(Error::Limit("headings"))
    );
    let results = "<w:p><w:r><w:t>x</w:t></w:r></w:p>".repeat(MAX_ENTRIES + 1);
    let xml = format!(
        "<w:p>{BEGIN}<w:r><w:instrText>TOC</w:instrText></w:r>{SEP}</w:p>{results}<w:p>{END}</w:p>"
    );
    assert_eq!(
        engine.inspect(&package_with_body(&xml)),
        Err(Error::Limit("entries"))
    );
    assert!(matches!(
        engine.inspect(&package_with_body(&" ".repeat(MAX_XML_BYTES))),
        Err(Error::Open(_))
    ));
}

#[test]
fn empty_and_alternate_prefix_packages_can_be_reopened() {
    let engine = Engine::default();
    let mut parts = support::base_parts();
    parts.retain(|(name, _)| name != "word/styles.xml" && name != "word/_rels/document.xml.rels");
    let xml = format!(r#"<a:document xmlns:a="{WML}"><a:body/></a:document>"#);
    parts.push(("word/document.xml".into(), xml.into_bytes()));
    let empty = engine.insert(&support::build_parts(&parts), "TOC").unwrap();
    assert!(empty.report.fields[0].entries.is_empty());
    let p = heading("Heading9", "", "世界 &amp; A").replace("w:", "a:");
    let added = document_text(&empty.docx).replace("</a:body>", &format!("{p}</a:body>"));
    let result = engine.refresh(&replace_xml(&empty.docx, &added)).unwrap();
    let report = engine.inspect(&result.docx).unwrap();
    assert_eq!(report.fields[0].entries[0].text, "世界 & A");
    assert_eq!(report.headings[0].level, 9);
    assert!(report.diagnostics.is_empty());
}

#[test]
fn split_runs_manual_breaks_and_child_lock_are_preserved() {
    let engine = Engine::default();
    let locked = field("false", "").replace(
        r#"w:dirty="true"/>"#,
        r#"w:dirty="true"><w:fldLock/></w:fldChar>"#,
    );
    let raw = r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Missing"/></w:rPr><w:t>A</w:t><w:br/><w:t>B</w:t></w:r><w:r><w:tab/><w:t>C</w:t></w:r></w:p>"#;
    let body = format!("{locked}{raw}{}", heading("Heading2", "", "Second"));
    let result = engine
        .insert(&package_with_body(&body), r#" TOC \o "1-1" "#)
        .unwrap();
    assert!(document_text(&result.docx).contains(&locked));
    assert!(result.report.fields[1].locked);
    assert_eq!(result.report.fields[0].entries.len(), 1);
    assert_eq!(result.report.fields[0].entries[0].text, "A B C");
    assert!(!result.report.layout_diagnostics.is_empty());
}

#[test]
fn heading_jump_follows_leading_manual_break_and_retains_run_style() {
    let engine = Engine::default();
    let style = r#"<w:rPr><w:sz w:val="30"/></w:rPr>"#;
    for between in ["", "</w:r><w:r>"] {
        let raw = format!(
            r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r>{style}<w:br w:type="page"/>{between}<w:t>Title</w:t></w:r></w:p>"#
        );
        let output = engine.insert(&package_with_body(&raw), CODE).unwrap();
        let xml = document_text(&output.docx);
        assert!(xml.contains(r#"<w:br w:type="page"/></w:r><w:bookmarkStart "#));
        assert_eq!(
            xml.matches(style).count(),
            if between.is_empty() { 2 } else { 1 }
        );
        assert_eq!(output.report.fields[0].entries[0].page_number, Some(2));
        assert_eq!(engine.refresh(&output.docx).unwrap().docx, output.docx);
    }
}

#[test]
fn repeated_tocs_retarget_a_bookmark_beyond_a_page_or_column_break() -> Result<(), Error> {
    check_repeated_toc_targets("", "<w:r><w:t>Part</w:t><w:br/></w:r>", 1)
}

#[test]
fn repeated_tocs_follow_a_leading_break_in_a_hyperlink() -> Result<(), Error> {
    let link = r#"<w:hyperlink w:anchor="_TocTail"><w:r><w:br w:type="page"/></w:r></w:hyperlink>"#;
    check_repeated_toc_targets(link, "<w:r><w:t>Part</w:t><w:br/></w:r>", 2)?;
    // An unrelated field after the link must stay after the new bookmark.
    let following = format!(
        r#"{BEGIN}<w:r><w:instrText> REF _TocTail </w:instrText></w:r>{SEP}<w:r><w:t>Part</w:t></w:r>{END}<w:r><w:br/></w:r>"#
    );
    check_repeated_toc_targets(link, &following, 2)
}

#[test]
fn repeated_tocs_preserve_a_ref_with_a_leading_break() -> Result<(), Error> {
    for end in [
        END,
        r#"<w:r><w:rPr><w:vanish/></w:rPr><w:fldChar w:fldCharType="end"/></w:r>"#,
    ] {
        let reference = format!(
            r#"{BEGIN}<w:r><w:instrText> REF _TocTail </w:instrText></w:r>{SEP}<w:r><w:br w:type="page"/><w:t>Part</w:t></w:r>{end}"#
        );
        check_repeated_toc_targets(&reference, "<w:r><w:br/></w:r>", 2)?;
    }
    Ok(())
}

fn check_repeated_toc_targets(
    before_target: &str,
    after_target: &str,
    page: u32,
) -> Result<(), Error> {
    let engine = Engine::default();
    let tail = r#"<w:bookmarkStart w:id="9" w:name="_TocTail"/><w:r><w:t>Appendix</w:t></w:r><w:bookmarkEnd w:id="9"/>"#;
    let link = r#"<w:p><w:hyperlink w:anchor="_TocTail"><w:r><w:t>See appendix</w:t></w:r></w:hyperlink></w:p>"#;
    let body = format!(
        r#"{}<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
        {before_target}{after_target}{tail}</w:p>{link}
        <w:sectPr><w:cols w:num="2"/></w:sectPr>"#,
        field("false", "").repeat(2)
    );
    let original = engine.refresh(&package_with_body(&body))?;
    assert_eq!(
        original.report.headings[0].bookmark.as_deref(),
        Some("_TocTail")
    );

    // Only the break changes. Both cached titles and displayed numbers still match.
    let xml = document_text(&original.docx);
    for kind in ["page", "column"] {
        let next = after_target.replace("<w:br/>", &format!(r#"<w:br w:type="{kind}"/>"#));
        let edited = xml.replace(after_target, &next);
        let input = replace_xml(&original.docx, &edited);
        let before = engine.inspect(&input)?;
        assert!(before.headings[0].bookmark.is_none());
        assert_eq!(before.diagnostics.len(), 2);
        let copy = engine.refresh(&input)?;
        assert_eq!(copy.input_diagnostics, before.diagnostics);
        let report = engine.inspect(&copy.docx)?;
        assert_eq!(report, copy.report);
        assert!(report.diagnostics.is_empty());
        let heading = &report.headings[0];
        let target = heading.bookmark.as_deref().expect("new heading target");
        assert_ne!(target, "_TocTail");
        assert_eq!(report.by_bookmark(target), Some(heading));
        let saved = document_text(&copy.docx);
        assert_eq!(heading.page_number, page);
        assert!(saved.contains(&format!("{before_target}<w:bookmarkStart ")));
        assert!(saved.contains(&format!(r#"w:name="{target}"/>{next}"#)));
        assert!(saved.contains(tail) && saved.contains(link));
        assert_eq!(report.fields.len(), 2);
        for (index, toc) in report.fields.iter().enumerate() {
            let diagnostic = &before.diagnostics[index];
            assert_eq!(diagnostic.field, index);
            assert_eq!(diagnostic.problem, Problem::BrokenTarget);
            assert_eq!(diagnostic.target.as_deref(), Some("_TocTail"));
            assert_eq!(toc.entries.len(), 1);
            let entry = &toc.entries[0];
            assert_eq!(entry.text, "Part Appendix");
            assert_eq!(entry.page_number, Some(page));
            assert_eq!(entry.hyperlink, heading.bookmark);
            assert_eq!(entry.page_ref, heading.bookmark);
        }
        assert_eq!(engine.refresh(&copy.docx)?.docx, copy.docx);
    }
    Ok(())
}

#[test]
fn a_bookmark_cannot_skip_the_title_to_escape_a_preserved_field() {
    let body = format!(
        r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
        {BEGIN}<w:r><w:instrText> REF Title </w:instrText></w:r>{SEP}
        <w:r><w:br w:type="page"/><w:t>Part</w:t><w:br w:type="page"/></w:r>
        {END}</w:p>"#
    );
    let input = package_with_body(&body);
    assert!(matches!(
        Engine::default().insert(&input, CODE),
        Err(Error::Invalid {
            reason: "no bookmark position in title segment",
            ..
        })
    ));
}

#[test]
fn reject_unsafe_or_oversize_sources_and_combined_output() {
    let mut engine = Engine::default();
    let bad_styles = format!(
        r#"<w:styles xmlns:w="{WML}"><w:style w:type="paragraph" w:styleId="X"/><w:style w:type="paragraph" w:styleId="X"/></w:styles>"#
    );
    for styles in [bad_styles.as_bytes(), &[0xff]] {
        assert!(engine
            .inspect(&package_with_parts("", &[("word/styles.xml", styles)]))
            .is_err());
    }
    for body in [
        "<w:p><w:pPr><w:p/></w:pPr></w:p>".into(),
        "<w:p><w:r><w:instrText>Orphan</w:instrText></w:r></w:p>".into(),
        field(
            "0",
            &format!("{BEGIN}<w:r><w:instrText> REF A </w:instrText></w:r>{END}"),
        ),
        format!(
            r#"<w:p><w:r><w:rPr><w:rFonts w:ascii="{}"/></w:rPr><w:t>A</w:t></w:r></w:p>"#,
            "x".repeat(257)
        ),
        heading(&"x".repeat(257), "", "A"),
        r#"<w:sectPr><w:pgMar w:left="x"/></w:sectPr>"#.into(),
        r#"<w:sectPr><w:pgNumType w:start="x"/></w:sectPr>"#.into(),
        "<w:p/>".repeat(50_001),
        heading("Normal", "", "a".repeat(1_000_001).as_str()),
    ] {
        let error = engine.refresh(&package_with_body(&body)).unwrap_err();
        assert!(error.to_string().contains("TOC"));
    }
    let bad_doc = format!(r#"<w:document xmlns:w="{WML}"><w:body/><w:body/></w:document>"#);
    assert!(engine
        .inspect(&package_with_parts(
            "",
            &[("word/document.xml", bad_doc.as_bytes())]
        ))
        .is_err());
    // Shared namespace declarations keep short titles compact. Each title
    // below has just 20 visible characters but occupies 100 escaped bytes.
    // The 18,000 entries fit the count and text budgets before XML expansion.
    let fields = field("false", "").repeat(12);
    let title = "&amp;".repeat(20);
    let input = package_with_body(&format!(
        "{fields}{}",
        heading("Heading1", "", &title).repeat(1500)
    ));
    assert!(matches!(
        engine.refresh(&input),
        Err(Error::Limit("rendered XML"))
    ));
    engine.custom_styles = (0..257).map(|n| (n.to_string(), 1)).collect();
    assert!(matches!(engine.inspect(&input), Err(Error::Limit(_))));
}

#[test]
fn rendered_xml_limit_counts_preserved_bytes_alongside_generated_fields_and_bookmarks() {
    const OUTPUT_LIMIT: usize = 8 * 1024 * 1024;
    let engine = Engine::default();
    let fields = field("false", "").repeat(2);
    let chapter = heading("Heading1", "", "A &amp; B");
    // A trailing comment survives every pass without changing pagination.
    // Measure the actual rendered bytes, independent of namespace spelling.
    let package = |padding: usize| {
        let body = format!("{fields}{chapter}<!--{}-->", "x".repeat(padding));
        assert!(support::wrap_document(&body).len() < MAX_XML_BYTES);
        package_with_body(&body)
    };
    let reference = engine.refresh(&package(0)).unwrap();
    assert_eq!(reference.report.fields.len(), 2);
    assert_eq!(reference.report.headings.len(), 1);
    let heading = &reference.report.headings[0];
    assert!(heading.bookmark.is_some());
    for field in &reference.report.fields {
        assert_eq!(field.entries.len(), 1);
        assert_eq!(field.entries[0].text, "A & B");
        assert_eq!(field.entries[0].hyperlink, heading.bookmark);
        assert_eq!(field.entries[0].page_ref, heading.bookmark);
        assert_eq!(field.entries[0].page_number, Some(heading.page_number));
    }
    let rendered = document_text(&reference.docx);
    assert_eq!(rendered.matches("xmlns:w=").count(), 1);
    let padding = OUTPUT_LIMIT - rendered.len();
    let over = package(padding + 1);
    let original = over.clone();
    assert!(matches!(
        engine.refresh(&over),
        Err(Error::Limit("rendered XML"))
    ));
    assert_eq!(over, original);

    let exact = engine.refresh(&package(padding)).expect("exactly 8 MiB");
    assert_eq!(document_text(&exact.docx).len(), OUTPUT_LIMIT);
    assert_eq!(exact.report, reference.report);
    assert_eq!(engine.inspect(&exact.docx).unwrap(), exact.report);
}
