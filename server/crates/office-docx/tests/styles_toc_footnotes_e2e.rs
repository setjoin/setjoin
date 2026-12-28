//! WordSet style resolution, outline planning and integrity checks on synthetic DOCX parts.

mod support;

use setjoin_office_docx::bookmark_ref_integrity::{self as bookmarks, Error as BookmarkError};
use setjoin_office_docx::footnote_ref_integrity::{self as notes, Error as NoteError};
use setjoin_office_docx::style_cascade::{Property, Value};
use setjoin_office_docx::style_cascade_guard::{
    self as styles, Error as StyleError, StyleCascadeGuard,
};
use setjoin_office_docx::style_inheritance_cap as inheritance;
use setjoin_office_docx::toc_footnote_plan::{
    build_outline, reindex_notes, Error as PlanError,
    NoteKind::{Endnote, Footnote},
    TocEntry, TocOptions,
};
use setjoin_office_docx::{Document, OpenError, ParagraphFormat, RunDraft};
use support::{wrap_document, WML};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sheet(body: &str) -> String {
    format!("<w:styles xmlns:w='{WML}'>{body}</w:styles>")
}

fn footnotes(body: &str) -> String {
    format!("<w:footnotes xmlns:w='{WML}'>{body}</w:footnotes>")
}

#[test]
fn saved_heading_resolves_against_preserved_styles_and_enters_the_outline() -> TestResult {
    let xml = sheet(
        "<w:docDefaults><w:rPrDefault><w:rPr><w:sz w:val='24'/></w:rPr></w:rPrDefault></w:docDefaults>
         <w:style w:styleId='Heading1'>
           <w:basedOn w:val='Base'/><w:next w:val='Body'/><w:link w:val='Accent'/>
           <w:rPr><w:b w:val='off'/></w:rPr>
         </w:style>
         <w:style w:styleId='Base'><w:rPr><w:b/><w:color w:val='123456'/></w:rPr></w:style>
         <w:style w:styleId='Body'><w:rPr><w:i/></w:rPr></w:style>
         <w:style w:styleId='Accent' w:type='character'><w:rPr><w:caps/></w:rPr></w:style>",
    );
    let package = support::package_with_parts("<w:p/>", &[("word/styles.xml", xml.as_bytes())]);
    let mut doc = Document::open(&package)?;
    doc.insert_paragraph(
        1,
        &[RunDraft::plain("Terms & 条款")],
        &ParagraphFormat::styled("Heading1"),
    )?;
    let saved = doc.save()?;
    let parts = support::unzip(&saved);
    let saved_styles = std::str::from_utf8(&parts["word/styles.xml"])?;
    assert_eq!(saved_styles, xml);
    let guard = StyleCascadeGuard::parse(saved_styles)?;
    let entries = build_outline(
        std::str::from_utf8(&parts["word/document.xml"])?,
        TocOptions::default(),
    )?;
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(
        (entry.paragraph, entry.level, entry.text.as_str()),
        (1, 1, "Terms & 条款")
    );

    let reopened = Document::open(&saved)?;
    let paragraph = &reopened.paragraphs().expect("editable copy")[entry.paragraph];
    let style = guard.resolve(paragraph.style_id().expect("heading style"))?;
    assert_eq!(style.kind, styles::Kind::Paragraph);
    assert_eq!(style.chain, ["Base", "Heading1"]);
    assert_eq!((style.next, style.link), (Some("Body"), Some("Accent")));
    assert_eq!(style.properties.len(), 3);
    assert_eq!(
        style.properties["rPr.sz"],
        Property {
            value: Value::Set("24"),
            source: None
        }
    );
    assert_eq!(
        style.properties["rPr.color"],
        Property {
            value: Value::Set("123456"),
            source: Some("Base")
        }
    );
    assert_eq!(
        style.properties["rPr.b"],
        Property {
            value: Value::Unset,
            source: Some("Heading1")
        }
    );
    Ok(())
}

#[test]
fn inheritance_and_all_reference_paths_count_both_endpoints() -> TestResult {
    let mut body = String::from("<w:style w:styleId='S0'><w:rPr><w:b/></w:rPr></w:style>");
    for i in 1..styles::MAX_DEPTH {
        body.push_str(&format!(
            "<w:style w:styleId='S{i}'><w:basedOn w:val='S{}'/></w:style>",
            i - 1
        ));
    }
    let last = format!("S{}", styles::MAX_DEPTH - 1);
    let xml = sheet(&body);
    let guard = StyleCascadeGuard::parse(&xml)?;
    assert_eq!(inheritance::validate(&xml)?.max_depth, styles::MAX_DEPTH);
    assert_eq!(guard.report().max_reference_depth, styles::MAX_DEPTH);
    assert_eq!(guard.report().max_inheritance_depth, styles::MAX_DEPTH);
    let resolved = guard.resolve(&last)?;
    assert_eq!(resolved.chain.len(), styles::MAX_DEPTH);
    assert_eq!(resolved.properties["rPr.b"].source, Some("S0"));

    let extend = |edge: &str| {
        sheet(&format!(
            "{body}<w:style w:styleId='Heading1'><w:{edge} w:val='{last}'/></w:style>"
        ))
    };
    let deeper = extend("basedOn");
    assert_eq!(
        inheritance::validate(&deeper),
        Err(inheritance::Error::DepthLimit)
    );
    assert_eq!(styles::validate(&deeper), Err(StyleError::Limit("depth")));
    let longer = extend("next");
    assert_eq!(inheritance::validate(&longer)?.max_depth, styles::MAX_DEPTH);
    assert_eq!(styles::validate(&longer), Err(StyleError::Limit("depth")));
    Ok(())
}

#[test]
fn overridden_properties_still_consume_style_and_chain_budgets() -> Result<(), StyleError> {
    let fields: String = (0..styles::MAX_PROPERTIES_PER_STYLE)
        .map(|i| format!("<w:f{i}/>"))
        .collect();
    let mut body = String::new();
    let layers = styles::MAX_CHAIN_PROPERTIES / styles::MAX_PROPERTIES_PER_STYLE;
    for i in 0..layers {
        body.push_str(&format!("<w:style w:styleId='S{i}'>"));
        if i > 0 {
            body.push_str(&format!("<w:basedOn w:val='S{}'/>", i - 1));
        }
        body.push_str(&format!("<w:rPr>{fields}</w:rPr></w:style>"));
    }
    let last = format!("S{}", layers - 1);
    let guard = StyleCascadeGuard::parse(&sheet(&body))?;
    let resolved = guard.resolve(&last)?;
    assert_eq!(resolved.properties.len(), styles::MAX_PROPERTIES_PER_STYLE);
    assert!(resolved
        .properties
        .values()
        .all(|p| p.source == Some(last.as_str())));
    let excess = body.replacen("</w:rPr>", "<w:b/></w:rPr>", 1);
    assert_eq!(
        styles::validate(&sheet(&excess)),
        Err(StyleError::Limit("properties"))
    );
    body.push_str(&format!(
        "<w:style w:styleId='Heading1'><w:basedOn w:val='{last}'/><w:rPr><w:b/></w:rPr></w:style>"
    ));
    assert_eq!(
        styles::validate(&sheet(&body)),
        Err(StyleError::Limit("chain properties"))
    );
    Ok(())
}

#[test]
fn shared_parent_reaches_the_expansion_and_style_count_limits_together() -> TestResult {
    let per_style = styles::MAX_EXPANDED_PROPERTIES / styles::MAX_STYLES;
    let fields: String = (0..per_style).map(|i| format!("<w:f{i}/>")).collect();
    let parent = format!("<w:style w:styleId='Base'><w:rPr>{fields}</w:rPr></w:style>");
    let children: String = (1..styles::MAX_STYLES)
        .map(|i| format!("<w:style w:styleId='S{i}'><w:basedOn w:val='Base'/></w:style>"))
        .collect();
    let full = sheet(&format!("{parent}{children}"));
    let report = styles::validate(&full)?;
    assert_eq!(report.styles, styles::MAX_STYLES);
    assert_eq!(report.expanded_properties, styles::MAX_EXPANDED_PROPERTIES);
    assert_eq!(inheritance::validate(&full)?.max_depth, 2);

    let extra_property = children.replacen("</w:style>", "<w:rPr><w:b/></w:rPr></w:style>", 1);
    assert_eq!(
        styles::validate(&sheet(&format!("{parent}{extra_property}"))),
        Err(StyleError::Limit("expanded properties"))
    );
    let extra_style = sheet(&format!("{parent}{children}<w:style w:styleId='Extra'/>"));
    assert_eq!(
        styles::validate(&extra_style),
        Err(StyleError::Limit("styles"))
    );
    assert_eq!(
        inheritance::validate(&extra_style),
        Err(inheritance::Error::StyleLimit)
    );
    Ok(())
}

#[test]
fn unused_style_errors_reject_the_entire_sheet() {
    for (extra, expected) in [
        (
            "<w:style w:styleId='Heading&#49;'/>",
            StyleError::DuplicateId,
        ),
        (
            "<w:style w:styleId='A'><w:next w:val='heading1'/></w:style>",
            StyleError::MissingTarget,
        ),
        (
            "<w:style w:styleId='A'><w:link w:val='Heading1'/></w:style>",
            StyleError::Invalid("reference kind"),
        ),
        (
            "<w:style w:styleId='A'><w:next w:val='B'/></w:style>
          <w:style w:styleId='B'><w:basedOn w:val='A'/></w:style>",
            StyleError::Cycle,
        ),
    ] {
        let xml = sheet(&format!("<w:style w:styleId='Heading1'/>{extra}"));
        assert_eq!(styles::validate(&xml), Err(expected), "{extra}");
    }
}

fn chapter(first: i32, second: i32) -> String {
    wrap_document(&format!(
        "<w:p><w:pPr><w:pStyle w:val='Heading1'/></w:pPr>
           <w:r><w:t>Terms</w:t><w:footnoteReference w:id='{first}'/></w:r></w:p>
         <w:p><w:r><w:endnoteReference w:id='{first}'/></w:r></w:p>
         <w:p><w:pPr><w:pStyle w:val='Heading 3'/></w:pPr>
           <w:r><w:t>Fees</w:t><w:tab/><w:t>费用</w:t><w:footnoteReference w:id='{second}'/></w:r></w:p>
         <w:p><w:bookmarkStart w:id='1' w:name='_TOC2'/><w:bookmarkEnd w:id='1'/>
           <w:hyperlink w:anchor='_Toc3'/><w:fldSimple w:instr='REF _toc2'/></w:p>"
    ))
}

fn link_headings(xml: &str, outline: &[TocEntry]) -> String {
    let tree = roxmltree::Document::parse(xml).expect("reindexed chapter");
    let paragraphs: Vec<_> = tree
        .descendants()
        .filter(|n| n.has_tag_name((WML, "p")))
        .collect();
    let mut linked = xml.to_owned();
    // Work backwards so each single-run heading keeps its original byte offsets.
    for entry in outline.iter().rev() {
        let run = paragraphs[entry.paragraph]
            .children()
            .find(|n| n.has_tag_name((WML, "r")))
            .expect("heading run");
        let id = entry.bookmark_id;
        let name = &entry.anchor;
        linked.insert_str(run.range().end, &format!("<w:bookmarkEnd w:id='{id}'/>"));
        linked.insert_str(
            run.range().start,
            &format!("<w:bookmarkStart w:id='{id}' w:name='{name}'/>"),
        );
    }
    let index: String = outline
        .iter()
        .map(|e| format!("<w:fldSimple w:instr='PAGEREF {}'/>", e.anchor))
        .collect();
    linked.insert_str(paragraphs[0].range().start, &format!("<w:p>{index}</w:p>"));
    linked
}

fn chapter_footnotes(first: i32, second: i32) -> String {
    footnotes(&format!(
        "<w:footnote w:id='-1' w:type='separator'/>
         <w:footnote w:id='0' w:type='continuationSeparator'/>
         <w:footnote w:id='{second}'><w:p><w:r><w:footnoteRef/><w:t>Fee</w:t></w:r></w:p></w:footnote>
         <w:footnote w:id='{first}'><w:p><w:r><w:footnoteRef/><w:t>Term</w:t></w:r></w:p></w:footnote>"
    ))
}

#[test]
fn note_reindexing_preserves_the_outline_and_its_bookmark_targets() -> TestResult {
    let ends = |id| format!("<w:endnotes xmlns:w='{WML}'><w:endnote w:id='{id}'/></w:endnotes>");
    let doc = chapter(42, 1);
    let foot = chapter_footnotes(42, 1);
    let end = ends(42);
    let counts = notes::Counts {
        footnotes: 2,
        endnotes: 1,
    };
    assert_eq!(notes::validate(&doc, Some(&foot), Some(&end))?, counts);
    let outline = build_outline(&doc, TocOptions::default())?;
    let targets: Vec<_> = outline
        .iter()
        .map(|e| {
            (
                e.paragraph,
                e.section_number.as_str(),
                e.text.as_str(),
                e.bookmark_id,
                e.anchor.as_str(),
            )
        })
        .collect();
    assert_eq!(
        targets,
        [
            (0, "1", "Terms", 4, "_Toc4"),
            (2, "1.0.1", "Fees 费用", 5, "_Toc5")
        ]
    );

    let plan = reindex_notes(&doc, Some(&foot), Some(&end))?;
    let order: Vec<_> = plan
        .assignments
        .iter()
        .map(|a| (a.kind, a.old_id, a.new_id))
        .collect();
    assert_eq!(
        order,
        [(Footnote, 42, 1), (Endnote, 42, 1), (Footnote, 1, 2)]
    );
    assert_eq!(plan.document_xml, chapter(1, 2));
    assert_eq!(plan.footnotes_xml, Some(chapter_footnotes(1, 2)));
    assert_eq!(plan.endnotes_xml, Some(ends(1)));
    assert_eq!(
        build_outline(&plan.document_xml, TocOptions::default())?,
        outline
    );

    let linked = link_headings(&plan.document_xml, &outline);
    assert_eq!(
        bookmarks::validate(&linked)?,
        bookmarks::Report {
            bookmarks: 3,
            references: 3,
            max_reference_depth: 0,
        }
    );
    let foot = plan.footnotes_xml.as_deref();
    let end = plan.endnotes_xml.as_deref();
    assert_eq!(notes::validate(&linked, foot, end)?, counts);
    let again = reindex_notes(&linked, foot, end)?;
    assert_eq!(again.document_xml, linked);
    assert_eq!(again.footnotes_xml, plan.footnotes_xml);
    assert_eq!(again.endnotes_xml, plan.endnotes_xml);
    Ok(())
}

#[test]
fn outline_depth_filter_precedes_entry_budget_and_keeps_reserved_ids() -> Result<(), PlanError> {
    let doc = chapter(42, 1);
    let options = TocOptions {
        max_depth: 2,
        max_entries: 1,
    };
    let entries = build_outline(&doc, options)?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].anchor, "_Toc4");
    assert_eq!(
        build_outline(
            &doc,
            TocOptions {
                max_depth: 3,
                ..options
            }
        ),
        Err(PlanError::Limit("TOC entries"))
    );
    for max_depth in [0, 10] {
        assert_eq!(
            build_outline(
                &doc,
                TocOptions {
                    max_depth,
                    ..options
                }
            ),
            Err(PlanError::Invalid("max depth"))
        );
    }
    Ok(())
}

#[test]
fn split_pageref_reserves_missing_targets_up_to_the_byte_limit() -> Result<(), PlanError> {
    let field = |suffix: &str| {
        let padding = " ".repeat(bookmarks::MAX_INSTRUCTION_BYTES - "PAGEREF _Toc1".len());
        wrap_document(&format!(
            "<w:p><w:pPr><w:pStyle w:val='Heading1'/></w:pPr><w:r><w:t>Title</w:t></w:r></w:p>
             <w:p><w:r><w:fldChar w:fldCharType='begin'/></w:r>
             <w:r><w:instrText>PAGE</w:instrText></w:r>
             <w:r><w:instrText>REF {padding}_Toc1{suffix}</w:instrText></w:r>
             <w:r><w:fldChar w:fldCharType='end'/></w:r></w:p>"
        ))
    };
    let full = field("");
    assert_eq!(
        build_outline(&full, TocOptions::default())?[0].anchor,
        "_Toc2"
    );
    assert_eq!(
        bookmarks::validate(&full),
        Err(BookmarkError::MissingTarget)
    );
    let over = field("2");
    assert_eq!(
        build_outline(&over, TocOptions::default()),
        Err(PlanError::Limit("instruction"))
    );
    assert_eq!(
        bookmarks::validate(&over),
        Err(BookmarkError::Limit("instruction bytes"))
    );
    Ok(())
}

#[test]
fn installing_a_toc_target_consumes_one_more_bookmark_level() -> TestResult {
    let limit = bookmarks::MAX_BOOKMARK_DEPTH;
    for depth in [limit - 1, limit] {
        let starts: String = (1..=depth)
            .map(|id| format!("<w:bookmarkStart w:id='{id}' w:name='Range{id}'/>"))
            .collect();
        let ends: String = (1..=depth)
            .rev()
            .map(|id| format!("<w:bookmarkEnd w:id='{id}'/>"))
            .collect();
        let doc = wrap_document(&format!(
            "<w:p><w:pPr><w:pStyle w:val='Heading1'/></w:pPr>
             {starts}<w:r><w:t>Title</w:t></w:r>{ends}</w:p>"
        ));
        assert_eq!(bookmarks::validate(&doc)?.bookmarks, depth);
        let outline = build_outline(&doc, TocOptions::default())?;
        assert_eq!(outline.len(), 1);
        let linked = link_headings(&doc, &outline);
        if depth == limit {
            assert_eq!(
                bookmarks::validate(&linked),
                Err(BookmarkError::Limit("bookmark depth"))
            );
        } else {
            let report = bookmarks::validate(&linked)?;
            assert_eq!((report.bookmarks, report.references), (limit, 1));
        }
    }
    Ok(())
}

#[test]
fn note_rewrites_cannot_repair_invalid_bookmark_ranges_or_cycles() -> Result<(), PlanError> {
    let foot = footnotes("<w:footnote w:id='8'/>");
    for (content, expected) in [
        ("<w:bookmarkEnd w:id='8'/>", BookmarkError::MismatchedEnd(8)),
        (
            "<w:bookmarkEnd w:id='1'/>
          <w:bookmarkStart w:id='2' w:name='top'/><w:bookmarkEnd w:id='2'/>",
            BookmarkError::DuplicateName,
        ),
        (
            "<w:fldSimple w:instr='REF Sub'/><w:bookmarkEnd w:id='1'/>
          <w:bookmarkStart w:id='2' w:name='Sub'/><w:fldSimple w:instr='PAGEREF Top'/>
          <w:bookmarkEnd w:id='2'/>",
            BookmarkError::CircularReference,
        ),
    ] {
        let doc = wrap_document(&format!(
            "<w:p><w:bookmarkStart w:id='1' w:name='Top'/>
             <w:r><w:footnoteReference w:id='8'/></w:r>{content}</w:p>"
        ));
        assert_eq!(bookmarks::validate(&doc), Err(expected));
        let plan = reindex_notes(&doc, Some(&foot), None)?;
        assert_eq!(bookmarks::validate(&plan.document_xml), Err(expected));
    }
    Ok(())
}

#[test]
fn invalid_note_pairs_fail_both_validation_and_planning() {
    let anchor = "<w:footnoteReference w:id='7'/>";
    let note = "<w:footnote w:id='7'/>";
    let nested = "<w:footnote w:id='7'><w:p><w:r>
                  <w:endnoteReference w:id='7'/></w:r></w:p></w:footnote>";
    for (refs, defs, validation, planning) in [
        (
            anchor,
            "",
            NoteError::MissingDefinition(Footnote, 7),
            PlanError::MissingDefinition(Footnote, 7),
        ),
        (
            "",
            note,
            NoteError::OrphanDefinition(Footnote, 7),
            PlanError::OrphanDefinition(Footnote, 7),
        ),
        (
            "<w:footnoteReference w:id='0'/>",
            "",
            NoteError::ReservedReference(Footnote, 0),
            PlanError::ReservedReference(Footnote, 0),
        ),
        (
            "<w:footnoteReference/>",
            "",
            NoteError::InvalidId(Footnote),
            PlanError::MissingId(Footnote),
        ),
        (
            "<w:footnoteReference w:id='7'/><w:footnoteReference w:id='07'/>",
            note,
            NoteError::DuplicateReference(Footnote, 7),
            PlanError::DuplicateReference(Footnote, 7),
        ),
        (
            anchor,
            "<w:footnote w:id='7'/><w:footnote w:id='07'/>",
            NoteError::DuplicateDefinition(Footnote, 7),
            PlanError::DuplicateDefinition(Footnote, 7),
        ),
        (
            anchor,
            nested,
            NoteError::NestedReference(Footnote, 7),
            PlanError::Invalid("nested note reference"),
        ),
    ] {
        let doc = wrap_document(&format!("<w:p><w:r>{refs}</w:r></w:p>"));
        let foot = footnotes(defs);
        assert_eq!(notes::validate(&doc, Some(&foot), None), Err(validation));
        assert_eq!(reindex_notes(&doc, Some(&foot), None), Err(planning));
    }
}

#[test]
fn both_note_kinds_share_the_same_reference_limit_during_reindexing() -> TestResult {
    let limit = notes::MAX_NOTE_REFERENCES;
    let refs: String = (1..limit)
        .map(|id| format!("<w:footnoteReference w:id='{id}'/>"))
        .collect();
    let defs: String = (1..limit)
        .map(|id| format!("<w:footnote w:id='{id}'/>"))
        .collect();
    let foot = footnotes(&defs);
    let end = format!("<w:endnotes xmlns:w='{WML}'><w:endnote w:id='9'/></w:endnotes>");
    let body = |extra: &str| {
        wrap_document(&format!(
            "<w:p><w:r>{refs}<w:endnoteReference w:id='9'/>{extra}</w:r></w:p>"
        ))
    };
    let plan = reindex_notes(&body(""), Some(&foot), Some(&end))?;
    assert_eq!(plan.assignments.len(), limit);
    assert_eq!(
        notes::validate(
            &plan.document_xml,
            plan.footnotes_xml.as_deref(),
            plan.endnotes_xml.as_deref()
        )?,
        notes::Counts {
            footnotes: limit - 1,
            endnotes: 1
        }
    );
    let over = body("<w:endnoteReference w:id='10'/>");
    assert_eq!(
        notes::validate(&over, Some(&foot), Some(&end)),
        Err(NoteError::Limit("references"))
    );
    assert_eq!(
        reindex_notes(&over, Some(&foot), Some(&end)),
        Err(PlanError::Limit("note references"))
    );
    Ok(())
}

#[test]
fn growing_an_id_can_push_a_reindexed_note_one_byte_over_budget() -> TestResult {
    // The last reference assigns ID 10 to a definition whose original ID is 1.
    let refs: String = (2..=10)
        .chain([1])
        .map(|id| format!("<w:footnoteReference w:id='{id}'/>"))
        .collect();
    let doc = wrap_document(&format!("<w:p><w:r>{refs}</w:r></w:p>"));
    let small: String = (2..=10)
        .map(|id| format!("<w:footnote w:id='{id}'/>"))
        .collect();
    let large = |text: &str| {
        format!("<w:footnote w:id='1'><w:p><w:r><w:t>文{text}</w:t></w:r></w:p></w:footnote>")
    };
    let padding = "x".repeat(notes::MAX_NOTE_BYTES - large("").len());
    let foot = footnotes(&format!("{small}{}", large(&padding)));
    assert_eq!(notes::validate(&doc, Some(&foot), None)?.footnotes, 10);
    let plan = reindex_notes(&doc, Some(&foot), None)?;
    assert_eq!(
        notes::validate(&plan.document_xml, plan.footnotes_xml.as_deref(), None),
        Err(NoteError::Limit("note bytes"))
    );
    Ok(())
}

#[test]
fn malformed_xml_is_rejected_by_every_reader() {
    let xml = "<broken";
    assert_eq!(styles::validate(xml), Err(StyleError::Invalid("XML")));
    assert_eq!(bookmarks::validate(xml), Err(BookmarkError::Invalid("XML")));
    assert_eq!(
        notes::validate(xml, None, None),
        Err(NoteError::Invalid("XML"))
    );
    for error in [
        build_outline(xml, TocOptions::default()).expect_err("broken outline"),
        reindex_notes(xml, None, None).expect_err("broken note source"),
    ] {
        assert!(
            matches!(error, PlanError::Xml(OpenError::InvalidXml { part, .. }) if part == "word/document.xml")
        );
    }
}
