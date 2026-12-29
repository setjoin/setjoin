//! Hidden content remains in the source DOCX, outside visible text and layout.
mod support;

use setjoin_office_docx::{
    export_document_pdf,
    flow::{FlowDocument, FlowError, VerticalMerge},
    pagination::{LayoutDocument, LayoutParagraph},
    toc, Document, EditError, Limits, OpenError, ParagraphFormat, PdfExportOptions, RunDraft,
    RunStyle,
};
use support::{document_text, package_with_body, package_with_parts, paragraph_texts, unzip, WML};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn package(body: &str, definitions: &str) -> Vec<u8> {
    let styles = format!("<w:styles xmlns:w='{WML}'>{definitions}</w:styles>");
    package_with_parts(body, &[("word/styles.xml", styles.as_bytes())])
}

const STYLES: &str = "
    <w:style w:styleId='Heading1'><w:basedOn w:val='Base'/>
        <w:rPr><w:vanish w:val='off'/></w:rPr></w:style>
    <w:style w:styleId='Base'><w:rPr><w:vanish/></w:rPr></w:style>
    <w:style w:type='character' w:styleId='Mask'><w:basedOn w:val='Flip'/>
        <w:rPr><w:vanish w:val='0'/></w:rPr></w:style>
    <w:style w:type='character' w:styleId='Flip'><w:rPr><w:vanish/></w:rPr></w:style>
    <w:style w:type='character' w:styleId='Twice'><w:basedOn w:val='Mask'/>
        <w:rPr><w:vanish w:val='on'/></w:rPr></w:style>";
const HEADING: &str = "<w:pPr><w:pStyle w:val='Heading1'/></w:pPr>";
const MASK: &str = "<w:rPr><w:rStyle w:val='Mask'/><w:sz w:val='120'/></w:rPr>";

#[test]
fn hidden_runs_survive_edits_and_never_reach_clean_pdf() -> TestResult {
    let styles = format!(
        "<w:docDefaults><w:rPrDefault><w:rPr><w:vanish/></w:rPr></w:rPrDefault></w:docDefaults>{STYLES}"
    );
    // The document default hides plain runs. Base toggles once and Heading1
    // leaves that toggle alone. A second character toggle cancels the first.
    let visible = "<w:r><w:t>Public</w:t></w:r>
        <w:r><w:rPr><w:rStyle w:val='Twice'/></w:rPr><w:t>A</w:t></w:r>
        <w:r><w:rPr><w:rStyle w:val='Mask'/><w:vanish w:val='false'/></w:rPr><w:t>B</w:t></w:r>";
    let body = format!(
        "<w:p>{HEADING}{visible}
            <w:r>{MASK}<w:t>https://hidden.invalid/内部</w:t><w:tab/><w:br/><w:cr/></w:r>
            <w:r><w:rPr><w:vanish w:val='1'/></w:rPr><w:t>direct</w:t></w:r>
        </w:p><w:p><w:r><w:t>default</w:t></w:r></w:p><w:p/>"
    );
    let original = package(&body, &styles);
    let mut doc = Document::open(&original)?;
    assert_eq!(doc.save()?, original);
    let control = Document::open(&package(
        &format!("<w:p>{HEADING}{visible}</w:p><w:p/><w:p/>"),
        &styles,
    ))?;
    let options = PdfExportOptions::default();
    let expected = export_document_pdf(&control, &options)?;
    let expected_layout = LayoutDocument::from_document(&control, options.section.clone())?;
    let verify = |doc: &Document| -> TestResult {
        assert_eq!(paragraph_texts(doc), ["PublicAB", "", ""]);
        let paragraphs = doc.paragraphs().ok_or("editable body")?;
        assert_eq!(paragraphs[0].runs()[3].text(), "");
        assert_eq!(
            LayoutParagraph::from_docx_paragraph(&paragraphs[0])
                .runs
                .len(),
            3
        );
        assert_eq!(
            LayoutDocument::from_document(doc, options.section.clone())?,
            expected_layout
        );
        let pdf = export_document_pdf(doc, &options)?;
        assert_eq!(pdf.hyperlink_count, 0);
        assert!(!pdf.used_unicode_font);
        assert_eq!(pdf, expected);
        Ok(())
    };
    verify(&doc)?;
    doc.set_run_text(0, 3, "https://hidden.invalid/更新\tline\nbreak")?;
    doc.insert_run(0, 3, &RunDraft::keep("extra", 3))?;
    doc.set_paragraph_text(1, "still hidden")?;
    doc.set_paragraph_text(2, "newly hidden")?;
    verify(&doc)?;
    let saved = doc.save()?;
    assert_eq!(
        unzip(&saved)["word/styles.xml"],
        unzip(&original)["word/styles.xml"]
    );
    let xml = document_text(&saved);
    for part in [
        "更新",
        "extra",
        "<w:tab/>",
        "<w:br/>",
        "still hidden",
        "newly hidden",
    ] {
        assert!(xml.contains(part), "{part}");
    }
    let mut reopened = Document::open(&saved)?;
    verify(&reopened)?;
    let masked = RunDraft::styled(
        "hidden draft",
        RunStyle {
            run_style: Some("Mask".into()),
            ..RunStyle::default()
        },
    );
    reopened.set_paragraph_runs(
        0,
        &[
            RunDraft::keep("Public", 0),
            RunDraft::keep("A", 1),
            RunDraft::keep("B", 2),
            masked,
        ],
    )?;
    verify(&reopened)?;
    reopened.insert_paragraph(
        0,
        &[RunDraft::plain("intro")],
        &ParagraphFormat::styled("Heading1"),
    )?;
    let shifted = Document::open(&reopened.save()?)?;
    for current in [&reopened, &shifted] {
        assert_eq!(paragraph_texts(current), ["intro", "PublicAB", "", ""]);
    }
    Ok(())
}

#[test]
fn default_styles_incomplete_bases_and_snapshot_properties() -> TestResult {
    let definitions = "
        <w:style w:styleId='Body' w:default='1'><w:basedOn w:val='Normal'/>
            <w:rPr><w:vanish/></w:rPr></w:style>
        <w:style w:styleId='Plain'><w:rPr><w:rPrChange><w:rPr><w:vanish/></w:rPr></w:rPrChange></w:rPr></w:style>
        <w:style w:type='character' w:default='1' w:styleId='DefaultChar'><w:rPr><w:vanish/></w:rPr></w:style>
        <w:style w:type='character' w:styleId='Clear'/>";
    let bytes = package(
        "<w:p><w:r><w:t>A</w:t></w:r>
            <w:r><w:rPr><w:rStyle w:val='Clear'/></w:rPr><w:t>hidden</w:t></w:r></w:p>
        <w:p><w:pPr><w:pStyle w:val='Plain'/></w:pPr>
            <w:r><w:t>hidden</w:t></w:r>
            <w:r><w:rPr><w:rStyle w:val='Clear'/></w:rPr><w:t>B</w:t></w:r></w:p>",
        definitions,
    );
    let doc = Document::open(&bytes)?;
    assert_eq!(paragraph_texts(&doc), ["A", "B"]);
    let options = PdfExportOptions::default();
    let layout = LayoutDocument::from_document(&doc, options.section)?;
    assert_eq!(layout.paragraphs()[0].runs[0].text, "A");
    assert_eq!(layout.paragraphs()[1].runs[0].text, "B");
    Ok(())
}

#[test]
fn flow_preserves_physical_indices_and_hidden_vertical_continuations() -> TestResult {
    let definitions = format!(
        "{STYLES}
        <w:style w:styleId='Covered' w:type='table'><w:rPr><w:vanish/></w:rPr></w:style>"
    );
    let bytes = package(&format!(
        "<w:p><w:r>{MASK}<w:t>hidden</w:t><w:tab/><w:br/></w:r><w:r><w:t>old</w:t></w:r></w:p>
        <w:tbl><w:tblPr><w:tblStyle w:val='Covered'/></w:tblPr><w:tblGrid><w:gridCol w:w='2000'/></w:tblGrid>
            <w:tr><w:tc><w:tcPr><w:vMerge w:val='restart'/></w:tcPr>
                <w:p>{HEADING}<w:r><w:t>Label</w:t></w:r>
                <w:r>{MASK}<w:t>secret</w:t></w:r></w:p>
            </w:tc></w:tr>
            <w:tr><w:tc><w:tcPr><w:vMerge/></w:tcPr>
                <w:p><w:r><w:t>continuation</w:t><w:tab/><w:cr/></w:r></w:p>
            </w:tc></w:tr>
        </w:tbl>"
    ), &definitions);
    let mut flow = FlowDocument::open(&bytes)?;
    let options = PdfExportOptions::default();
    let layout =
        |d: &FlowDocument| d.layout(&options.section, &options.metrics, &options.layout_config);
    let before = layout(&flow)?;
    flow.set_text(0, 0, "a much longer hidden edit")?;
    assert_eq!(layout(&flow)?, before);
    flow.set_text(0, 1, "shown")?;
    assert!(flow.set_text(0, 2, "invalid").is_err());
    flow.delete_row(1, 0)?;
    let saved = flow.save()?;
    let xml = document_text(&saved);
    for part in [
        "a much longer hidden edit",
        "secret",
        "continuation",
        "<w:cr/>",
    ] {
        assert!(xml.contains(part), "{part}");
    }
    let reopened = FlowDocument::open(&saved)?;
    for current in [&flow, &reopened] {
        let visible = &current.paragraph(0)?.text.runs;
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].text, "shown");
        let cell = &current.table(1)?.rows[0].cells[0];
        assert_eq!(cell.merge, Some(VerticalMerge::Restart));
        assert_eq!(cell.paragraphs[0].runs.len(), 1);
        assert_eq!(cell.paragraphs[0].runs[0].text, "Label");
        assert!(cell.paragraphs[1].runs.is_empty());
    }
    assert_eq!(layout(&flow)?, layout(&reopened)?);
    assert_eq!(reopened.save()?, saved);
    Ok(())
}

#[test]
fn row_promotion_cannot_rebind_the_hidden_property() -> TestResult {
    let bytes = package_with_body(&format!(
        "<w:tbl xmlns:x='urn:other'><w:tblGrid><w:gridCol w:w='2000'/></w:tblGrid>
        <w:tr><w:tc xmlns:x='{WML}'><w:tcPr><w:vMerge w:val='restart'/></w:tcPr>
            <w:p><w:r><w:rPr><x:vanish/></w:rPr><w:t>private</w:t></w:r></w:p></w:tc></w:tr>
        <w:tr><w:tc><w:tcPr><w:vMerge/></w:tcPr><w:p/></w:tc></w:tr></w:tbl>"
    ));
    let mut doc = FlowDocument::open(&bytes)?;
    assert!(doc.table(0)?.rows[0].cells[0].paragraphs[0].runs.is_empty());
    assert!(doc.delete_row(0, 0).is_err());
    assert_eq!(doc.save()?, bytes);
    Ok(())
}

#[test]
fn toc_filters_hidden_hyperlinks_breaks_and_cached_results_on_every_pass() -> TestResult {
    let hidden = "<w:hyperlink w:anchor='PrivateLink'>
        <w:r><w:rPr><w:vanish/><w:rPrChange><w:rPr><w:vanish w:val='off'/></w:rPr></w:rPrChange></w:rPr>
        <w:t>private</w:t><w:tab/><w:br w:type='page'/></w:r></w:hyperlink>";
    let locked = format!(
        "<w:p><w:r><w:fldChar w:fldCharType='begin' w:fldLock='1'/></w:r>
        <w:r><w:instrText> TOC </w:instrText></w:r>
        <w:r><w:fldChar w:fldCharType='separate'/></w:r>
        {hidden}<w:r><w:t>Cached</w:t><w:tab/><w:t>1</w:t></w:r>
        <w:r><w:fldChar w:fldCharType='end'/></w:r></w:p>"
    );
    let bytes = package(&format!(
        "{locked}
        <w:p>{HEADING}<w:r><w:t>hidden title</w:t><w:br w:type='column'/></w:r></w:p>
        <w:p>{HEADING}<w:r>{MASK}<w:t>Chapter</w:t></w:r>{hidden}
            <w:r><w:rPr><w:vanish w:val='0'/><w:rPrChange><w:rPr><w:vanish/></w:rPr></w:rPrChange></w:rPr>
                <w:t>One</w:t></w:r></w:p>"
    ), STYLES);
    let engine = toc::Engine::default();
    let original = engine.inspect(&bytes)?;
    assert_eq!(original.headings.len(), 1);
    assert_eq!(original.headings[0].text, "ChapterOne");
    assert_eq!(original.headings[0].paragraph, 2);
    assert_eq!(original.headings[0].page_number, 1);
    assert_eq!(original.fields[0].entries[0].text, "Cached");
    assert_eq!(original.fields[0].entries[0].hyperlink, None);
    let result = engine.insert(&bytes, r#"TOC \o "1-3" \h"#)?;
    let entries = &result.report.fields[0].entries;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].text, "ChapterOne");
    assert_eq!(entries[0].page_number, Some(1));
    assert_eq!(entries[0].hyperlink, result.report.headings[0].bookmark);
    let saved_xml = document_text(&result.docx);
    assert_eq!(saved_xml.matches("private").count(), 2);
    assert!(saved_xml.contains(&locked));
    assert_eq!(engine.inspect(&result.docx)?, result.report);
    assert_eq!(engine.refresh(&result.docx)?.docx, result.docx);
    Ok(())
}

#[test]
fn whitespace_leaves_must_be_empty_even_when_hidden() -> TestResult {
    let bytes = package_with_body(
        "<w:p><w:r><w:tab/><w:br/><w:cr/><w:tab></w:tab><w:br></w:br><w:cr></w:cr></w:r></w:p>",
    );
    assert_eq!(paragraph_texts(&Document::open(&bytes)?), ["\t\n\n\t\n\n"]);
    assert_eq!(
        FlowDocument::open(&bytes)?.paragraph(0)?.text.runs[0].text,
        "\t\n\n\t\n\n"
    );
    for name in ["tab", "br", "cr"] {
        for child in [
            "<w:t>note</w:t>",
            "text",
            " ",
            "<!--note-->",
            "<?note?>",
            "",
        ] {
            let node = if child.is_empty() {
                format!("<w:{name} w:val='unsupported'/>")
            } else {
                format!("<w:{name}>{child}</w:{name}>")
            };
            let bytes = package_with_body(&format!(
                "<w:p><w:r><w:rPr><w:vanish/></w:rPr>{node}</w:r></w:p>"
            ));
            let mut doc = Document::open(&bytes)?;
            assert!(doc.paragraphs().is_none(), "{node}");
            assert!(matches!(
                doc.set_run_text(0, 0, "lost"),
                Err(EditError::ReadOnly { .. })
            ));
            assert!(doc.save().is_err());
            assert!(FlowDocument::open(&bytes).is_err(), "{node}");
            assert!(toc::Engine::default().refresh(&bytes).is_err(), "{node}");
        }
    }
    Ok(())
}

#[test]
fn hidden_text_still_consumes_input_budgets_and_edits_are_atomic() -> TestResult {
    let bytes = package(
        &format!(
            "<w:p><w:r>{MASK}<w:t>{}</w:t><w:tab/></w:r></w:p>",
            "X".repeat(1_048_576)
        ),
        STYLES,
    );
    assert!(matches!(
        FlowDocument::open(&bytes),
        Err(FlowError::Limit("text bytes"))
    ));
    assert!(matches!(
        toc::Engine::default().inspect(&bytes),
        Err(toc::Error::Limit("layout"))
    ));
    let bytes = package(
        &format!("<w:p><w:r>{MASK}<w:t>hidden</w:t><w:tab/></w:r></w:p>"),
        STYLES,
    );
    let mut flow = FlowDocument::open(&bytes)?;
    assert!(matches!(
        flow.set_text(0, 0, &"Z".repeat(1_048_576)),
        Err(FlowError::Limit("text bytes"))
    ));
    assert_eq!(flow.save()?, bytes);
    flow.set_text(0, 0, "retry")?;
    assert!(document_text(&flow.save()?).contains("retry"));
    let sheet = format!("{STYLES}<!--{}-->", "x".repeat(2048));
    let bytes = package("<w:p/>", &sheet);
    let limits = Limits {
        max_document_xml_bytes: unzip(&bytes)["word/document.xml"].len(),
        ..Limits::default()
    };
    assert!(
        matches!(Document::open_with_limits(&bytes, &limits), Err(OpenError::PartTooLarge { part, .. }) if part == "word/styles.xml")
    );
    Ok(())
}

#[test]
fn conditional_style_references_cannot_expose_hidden_text() -> TestResult {
    let alternate = |property: &str| {
        format!(
            "<mc:AlternateContent xmlns:mc='http://schemas.openxmlformats.org/markup-compatibility/2006'
                xmlns:w14='http://schemas.microsoft.com/office/word/2010/wordml'>
                <mc:Choice Requires='w14'>{property}</mc:Choice>
                <mc:Fallback>{property}</mc:Fallback>
            </mc:AlternateContent>"
        )
    };
    let character = alternate("<w:rStyle w:val='Mask'/>");
    let paragraph = alternate("<w:pStyle w:val='Base'/>");
    let base = alternate("<w:basedOn w:val='Base'/>");
    let styles = format!("{STYLES}<w:style w:styleId='Derived'>{base}</w:style>");
    for bytes in [
        package(
            &format!("<w:p><w:r><w:rPr>{character}</w:rPr><w:t>private</w:t></w:r></w:p>"),
            STYLES,
        ),
        package(
            &format!("<w:p><w:pPr>{paragraph}</w:pPr><w:r><w:t>private</w:t></w:r></w:p>"),
            STYLES,
        ),
        package(
            "<w:p><w:pPr><w:pStyle w:val='Derived'/></w:pPr><w:r><w:t>private</w:t></w:r></w:p>",
            &styles,
        ),
    ] {
        let doc = Document::open(&bytes)?;
        assert!(doc.paragraphs().is_none());
        assert!(export_document_pdf(&doc, &PdfExportOptions::default()).is_err());
        assert!(matches!(
            FlowDocument::open(&bytes),
            Err(FlowError::Invalid(_))
        ));
        assert!(matches!(
            toc::Engine::default().inspect(&bytes),
            Err(toc::Error::Invalid { .. })
        ));
    }
    let table = alternate("<w:tblStyle w:val='Covered'/>");
    let bytes = package(
        &format!(
            "<w:tbl><w:tblPr>{table}</w:tblPr><w:tblGrid><w:gridCol w:w='2000'/></w:tblGrid>
             <w:tr><w:tc><w:p><w:r><w:t>private</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"
        ),
        "<w:style w:type='table' w:styleId='Covered'><w:rPr><w:vanish/></w:rPr></w:style>",
    );
    assert!(matches!(
        FlowDocument::open(&bytes),
        Err(FlowError::Invalid("unsupported nested visibility"))
    ));
    Ok(())
}

#[test]
fn unresolved_visibility_never_falls_back_to_exposing_text() -> TestResult {
    for broken in [
        "<w:style w:styleId='A'><w:basedOn w:val='A'/><w:rPr><w:vanish/></w:rPr></w:style>",
        "<w:style w:styleId='A'><w:rPr><w:vanish w:val='bad'/></w:rPr></w:style>",
        "<w:style w:styleId='A'><w:rPr><w:vanish val='0'/></w:rPr></w:style>",
        "<w:style w:styleId='A'><w:rPr><w:vanish><w:vanish/></w:vanish></w:rPr></w:style>",
        "<w:style w:styleId='A'><w:rPr><w:vanish/><w:vanish w:val='0'/></w:rPr></w:style>",
        "<w:style w:styleId='A'><w:tblStylePr><w:rPr><w:vanish/></w:rPr></w:tblStylePr></w:style>",
    ] {
        let bytes = package(
            "<w:p><w:pPr><w:pStyle w:val='A'/></w:pPr><w:r><w:t>private</w:t></w:r></w:p>",
            broken,
        );
        let doc = Document::open(&bytes)?;
        assert!(doc.paragraphs().is_none());
        assert!(export_document_pdf(&doc, &PdfExportOptions::default()).is_err());
        assert!(FlowDocument::open(&bytes).is_err());
        assert!(toc::Engine::default().inspect(&bytes).is_err());
    }
    let blank = package_with_parts("<w:p/>", &[("word/styles.xml", &[0xff])]);
    let mut doc = Document::open(&blank)?;
    assert!(doc.set_paragraph_text(0, "private").is_err());
    assert!(!doc.is_modified());
    assert_eq!(doc.save()?, blank);
    let mut flow = FlowDocument::open(&blank)?;
    assert!(flow.insert_paragraph(0, "private").is_err());
    assert_eq!(flow.save()?, blank);
    Ok(())
}
