//! Cross-editor checks for heading navigation (#1070) and references (#1071).

mod support;

use setjoin_office_docx::footnote_ref_integrity as notes;
use setjoin_office_docx::references::{
    CitationStyle, MissingSource,
    NoteKind::{Endnote, Footnote},
    ReferenceDocument, ReferenceError, Source,
};
use setjoin_office_docx::toc::{Engine, Error as TocError, Problem};
use setjoin_office_docx::toc_footnote_plan::{build_outline, TocOptions};
use setjoin_office_docx::ReadOnlyReason;
use support::{document_text, package_with_body, unzip, WML};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// Both editors can read an imported TOC with hyperlinks and literal page numbers.
// A B05 refresh adds nested PAGEREF fields, outside B07's field subset.
const FRONT: &str = r#"<w:p>
  <w:pPr><w:pStyle w:val="TOC1"/></w:pPr>
  <w:r><w:fldChar w:fldCharType="begin"/></w:r>
  <w:r><w:instrText> TOC \o "1-2" \h </w:instrText></w:r>
  <w:r><w:fldChar w:fldCharType="separate"/></w:r>
  <w:hyperlink w:anchor="_TocScope"><w:r><w:t>Scope</w:t><w:tab/><w:t>1</w:t></w:r></w:hyperlink>
</w:p>
<w:p>
  <w:pPr><w:pStyle w:val="TOC2"/></w:pPr>
  <w:hyperlink w:anchor="_TocData"><w:r><w:t>Data &amp; methods</w:t><w:tab/><w:t>2</w:t></w:r></w:hyperlink>
  <w:r><w:fldChar w:fldCharType="end"/></w:r>
</w:p>
<w:p>
  <w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
  <w:bookmarkStart w:id="1" w:name="_TocScope"/>
  <w:r><w:t>Scope</w:t></w:r><w:bookmarkEnd w:id="1"/>
</w:p>
<w:p>
  <w:pPr><w:pStyle w:val="Heading2"/><w:pageBreakBefore/></w:pPr>
  <w:bookmarkStart w:id="2" w:name="_TocData"/>
  <w:r><w:t>Data &amp; methods</w:t></w:r><w:bookmarkEnd w:id="2"/>
</w:p>"#;

fn paper() -> Vec<u8> {
    package_with_body(&format!(
        "{FRONT}<w:p><w:r><w:t>Survey</w:t></w:r></w:p>
         <w:p><w:r><w:t>Trial</w:t></w:r></w:p><w:sectPr/>"
    ))
}

#[test]
fn deleting_a_heading_in_references_leaves_a_broken_target_for_toc_refresh() -> TestResult {
    let input = paper();
    let engine = Engine::default();
    let original = engine.inspect(&input)?;
    assert!(original.diagnostics.is_empty());
    let data = original.by_bookmark("_TocData").expect("second heading");
    assert_eq!((data.paragraph, data.level, data.page_number), (3, 2, 2));

    let mut doc = ReferenceDocument::open(&input)?;
    doc.delete_paragraph(data.paragraph)?;
    let edited = doc.save()?;
    let stale = engine.inspect(&edited)?;
    assert_eq!(stale.diagnostics.len(), 1);
    let problem = &stale.diagnostics[0];
    assert_eq!(problem.problem, Problem::BrokenTarget);
    assert_eq!((problem.field, problem.paragraph), (0, 1));
    assert_eq!(problem.target.as_deref(), Some("_TocData"));

    let rebuilt = engine.refresh(&edited)?;
    assert_eq!(rebuilt.input_diagnostics, stale.diagnostics);
    let report = engine.inspect(&rebuilt.docx)?;
    assert_eq!(report, rebuilt.report);
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.headings.len(), 1);
    assert_eq!(report.fields.len(), 1);
    assert_eq!(report.fields[0].paragraphs, 0..1);
    assert_eq!(report.fields[0].entries.len(), 1);
    let entry = &report.fields[0].entries[0];
    assert_eq!(entry.text, "Scope");
    assert_eq!((entry.level, entry.page_number), (Some(1), Some(1)));
    assert_eq!(entry.hyperlink.as_deref(), Some("_TocScope"));
    assert_eq!(entry.page_ref, entry.hyperlink);
    let scope = report.at(0, 1).expect("heading after the shortened TOC");
    assert_eq!(report.by_bookmark("_TocScope"), Some(scope));
    assert_eq!(engine.refresh(&rebuilt.docx)?.docx, rebuilt.docx);
    assert!(matches!(
        ReferenceDocument::open(&rebuilt.docx),
        Err(ReferenceError::Unsupported("nested or malformed field"))
    ));
    Ok(())
}

fn source(id: &str, author: &str, title: &str) -> Source {
    Source {
        id: id.into(),
        author: author.into(),
        title: title.into(),
        year: "2024".into(),
    }
}

// Reopening computes labels from source tags. Check the actual saved results too.
fn cached_fields<'a>(tree: &'a roxmltree::Document<'_>) -> Vec<(&'a str, Vec<&'a str>)> {
    tree.descendants()
        .filter(|n| n.has_tag_name((WML, "fldSimple")))
        .map(|field| {
            let code = field.attribute((WML, "instr")).expect("field code").trim();
            let lines = field
                .descendants()
                .filter(|n| n.has_tag_name((WML, "t")))
                .filter_map(|n| n.text())
                .collect();
            (code, lines)
        })
        .collect()
}

#[test]
fn moving_evidence_renumbers_notes_and_citations_without_changing_toc_targets() -> TestResult {
    let input = paper();
    let engine = Engine::default();
    let report = engine.inspect(&input)?;
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.fields[0].entries.len(), 2);
    let data = report.by_bookmark("_TocData").expect("data heading");
    let survey = data.paragraph + 1;
    let trial = survey + 1;
    let mut doc = ReferenceDocument::open(&input)?;
    doc.set_style(CitationStyle::Ieee)?;
    doc.upsert_source(&source("S", "Ali", "Survey"))?;
    doc.upsert_source(&source("T", "Zhu", "Trial & results"))?;
    doc.insert_note(survey, Footnote, "Sample size")?;
    doc.insert_note(survey, Endnote, "Questionnaire")?;
    doc.insert_note(trial, Endnote, "Protocol")?;
    doc.insert_note(trial, Footnote, "Dose")?;
    doc.insert_citation(survey, "S")?;
    doc.insert_citation(trial, "T")?;
    doc.insert_citation(trial, "S")?;
    doc.insert_bibliography()?;
    doc.move_paragraph(trial, survey)?;
    let saved = doc.save()?;
    let reopened = ReferenceDocument::open(&saved)?;
    assert_eq!(reopened.save()?, saved);
    assert_eq!(reopened.style(), CitationStyle::Ieee);
    assert!(reopened.diagnostics().is_empty());
    assert_eq!(
        reopened
            .notes()
            .iter()
            .map(|n| (n.kind, n.id, n.number, n.paragraph, n.text.as_str()))
            .collect::<Vec<_>>(),
        [
            (Endnote, 1, 1, 4, "Protocol"),
            (Footnote, 1, 1, 4, "Dose"),
            (Footnote, 2, 2, 5, "Sample size"),
            (Endnote, 2, 2, 5, "Questionnaire"),
        ]
    );
    assert_eq!(
        reopened
            .citations()
            .iter()
            .map(|c| (c.paragraph, c.source_id.as_str(), c.display.as_str()))
            .collect::<Vec<_>>(),
        [(4, "T", "[1]"), (4, "S", "[2]"), (5, "S", "[2]")]
    );
    let parts = unzip(&saved);
    let xml = std::str::from_utf8(&parts["word/document.xml"])?;
    let foot = std::str::from_utf8(&parts["word/footnotes.xml"])?;
    let end = std::str::from_utf8(&parts["word/endnotes.xml"])?;
    assert_eq!(
        notes::validate(xml, Some(foot), Some(end))?,
        notes::Counts {
            footnotes: 2,
            endnotes: 2
        }
    );
    // The other note part and the heading bookmarks also contain IDs 1 and 2.
    assert_eq!(
        notes::validate(xml, Some(foot), None),
        Err(notes::Error::MissingDefinition(Endnote, 1))
    );
    assert_eq!(
        notes::validate(xml, None, Some(end)),
        Err(notes::Error::MissingDefinition(Footnote, 1))
    );
    assert_eq!(
        cached_fields(&roxmltree::Document::parse(xml)?),
        [
            ("CITATION T", vec!["[1]"]),
            ("CITATION S", vec!["[2]"]),
            ("CITATION S", vec!["[2]"]),
            (
                "BIBLIOGRAPHY",
                vec![
                    "[1] Zhu, “Trial & results,” 2024.",
                    "[2] Ali, “Survey,” 2024."
                ]
            ),
        ]
    );
    assert!(xml.contains(FRONT));
    assert_eq!(
        build_outline(xml, TocOptions::default())?,
        build_outline(&document_text(&input), TocOptions::default())?
    );
    let TocError::ReadOnly(reasons) = engine.refresh(&saved).expect_err("reference parts") else {
        panic!("expected read-only package");
    };
    for part in [
        "word/footnotes.xml",
        "word/endnotes.xml",
        "customXml/item1.xml",
    ] {
        assert!(reasons.contains(&ReadOnlyReason::UnsupportedPart(part.into())));
    }
    Ok(())
}

#[test]
fn a_matching_heading_bookmark_cannot_resolve_a_missing_citation_source() -> TestResult {
    let mut doc = ReferenceDocument::open(&paper())?;
    let survey = source("_TocData", "Ali", "Survey");
    doc.upsert_source(&survey)?;
    doc.insert_citation(4, &survey.id)?;
    doc.insert_citation(5, &survey.id)?;
    doc.insert_bibliography()?;
    doc.remove_source(&survey.id)?;
    let missing = doc.save()?;
    let mut reopened = ReferenceDocument::open(&missing)?;
    assert_eq!(
        reopened.diagnostics(),
        &[
            MissingSource {
                citation: 0,
                paragraph: 4,
                source_id: survey.id.clone()
            },
            MissingSource {
                citation: 1,
                paragraph: 5,
                source_id: survey.id.clone()
            },
        ]
    );
    assert!(reopened.bibliography().is_empty());
    let missing_xml = document_text(&missing);
    assert_eq!(
        cached_fields(&roxmltree::Document::parse(&missing_xml)?),
        [
            ("CITATION _TocData", vec!["[Missing source: _TocData]"]),
            ("CITATION _TocData", vec!["[Missing source: _TocData]"]),
            ("BIBLIOGRAPHY", vec![]),
        ]
    );
    reopened.upsert_source(&survey)?;
    let repaired = reopened.save()?;
    let result = ReferenceDocument::open(&repaired)?;
    assert!(result.diagnostics().is_empty());
    assert_eq!(result.sources()["_TocData"], survey);
    assert_eq!(result.bibliography().len(), 1);
    let xml = document_text(&repaired);
    assert!(xml.contains(FRONT));
    assert_eq!(
        cached_fields(&roxmltree::Document::parse(&xml)?),
        [
            ("CITATION _TocData", vec!["(Ali, 2024)"]),
            ("CITATION _TocData", vec!["(Ali, 2024)"]),
            ("BIBLIOGRAPHY", vec!["Ali. (2024). Survey."]),
        ]
    );
    Ok(())
}
