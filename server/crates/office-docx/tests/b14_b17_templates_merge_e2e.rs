//! Synthetic DOTX import, run-level merge and tracked branch review (#1073, #1074).

mod support;

use setjoin_office_docx::branch_merge::{
    BranchMerge, BranchReadAuthority, MergeError, Resolution, Source, Versions,
};
use setjoin_office_docx::review::Attribution;
use setjoin_office_docx::review_pipeline::{self, ReviewRequest};
use setjoin_office_docx::style_cascade::{Property, Value};
use setjoin_office_docx::templates::{Change, Error, Kind, Target, TemplateDocument};
use setjoin_office_docx::three_way_merge::{
    self, ConflictKind, ConflictTarget, MergeLimits, Paragraph, Run,
};
use setjoin_office_docx::Document;
use support::{package_with_parts, unzip, WML};

const STYLES: &str = "word/styles.xml";
const BODY: &str = r#"
<w:p><w:pPr><w:pStyle w:val="Title"/></w:pPr>
  <w:r><w:rPr><w:rStyle w:val="Label"/></w:rPr><w:t>第1章 &amp; Scope</w:t></w:r>
  <w:r><w:t xml:space="preserve"> (draft)</w:t></w:r>
</w:p>
<w:p><w:pPr><w:pStyle w:val="Body"/></w:pPr><w:r><w:t>Net 30</w:t></w:r></w:p>
<w:sectPr><w:cols w:num="2" w:space="360"/></w:sectPr>"#;

const TEMPLATE_STYLES: &str = r#"
<w:docDefaults><w:rPrDefault><w:rPr><w:sz w:val="22"/></w:rPr></w:rPrDefault></w:docDefaults>
<w:style w:type="paragraph" w:styleId="Body" w:default="1">
  <w:pPr><w:spacing w:after="120"/></w:pPr><w:rPr><w:b/></w:rPr>
</w:style>
<w:style w:type="paragraph" w:styleId="Heading">
  <w:basedOn w:val="Body"/><w:rPr><w:sz w:val="36"/></w:rPr>
</w:style>
<w:style w:type="paragraph" w:styleId="Title">
  <w:basedOn w:val="Heading"/><w:next w:val="Body"/><w:rPr><w:b/></w:rPr>
</w:style>
<w:style w:type="character" w:styleId="Label"><w:rPr><w:i/></w:rPr></w:style>
<w:style w:type="character" w:styleId="Accent">
  <w:basedOn w:val="Label"/><w:rPr><w:color w:val="215480"/></w:rPr>
</w:style>"#;

fn original() -> Vec<u8> {
    let sheet = format!(
        r#"<w:styles xmlns:w="{WML}">
          <w:style w:type="paragraph" w:styleId="Body"/>
          <w:style w:type="paragraph" w:styleId="Title"><w:rPr><w:sz w:val="28"/></w:rPr></w:style>
          <w:style w:type="character" w:styleId="Label"/>
        </w:styles>"#
    );
    package_with_parts(BODY, &[(STYLES, sheet.as_bytes())])
}

fn dotx(styles: &str) -> Vec<u8> {
    let types = support::content_types().replace("document.main+xml", "template.main+xml");
    let sheet = format!(r#"<w:styles xmlns:w="{WML}">{styles}</w:styles>"#);
    package_with_parts(
        "<w:p><w:r><w:t>Donor content</w:t></w:r></w:p>",
        &[
            ("[Content_Types].xml", types.as_bytes()),
            (STYLES, sheet.as_bytes()),
        ],
    )
}

#[test]
fn switching_styles_preserves_sections_and_failed_import_preserves_undo() {
    let bytes = original();
    let mut doc = TemplateDocument::open(&bytes).unwrap();
    let donor = dotx(TEMPLATE_STYLES);
    let preview = doc.preview(Change::Template(&donor)).unwrap();
    assert_eq!(doc.save(), bytes);
    assert_eq!(doc.effective(0, Some(0)).unwrap()["rPr.sz"], "28");
    assert_eq!(
        preview
            .styles()
            .chain(Kind::Paragraph, Some("Title"))
            .unwrap(),
        ["Body", "Heading", "Title"]
    );
    let label = preview.effective(0, Some(0)).unwrap();
    assert_eq!(label["rPr.sz"], "36");
    assert_eq!(label["pPr.spacing.after"], "120");
    assert_eq!(label["rPr.b"], "0");
    assert_eq!(label["rPr.i"], "1");
    assert_eq!(preview.effective(1, Some(0)).unwrap()["rPr.sz"], "22");
    doc.apply(Change::Template(&donor)).unwrap();
    let switched = doc.save();
    assert_eq!(switched, preview.save());
    let mut expected = unzip(&bytes);
    expected.insert(STYLES.into(), unzip(&donor)[STYLES].clone());
    assert_eq!(unzip(&switched), expected);

    doc.apply(Change::Bold {
        target: Target::Run {
            paragraph: 0,
            run: 0,
        },
        value: true,
    })
    .unwrap();
    let edited = doc.save();
    let reopened = TemplateDocument::open(&edited).unwrap();
    assert_eq!(reopened.effective(0, Some(0)).unwrap()["rPr.b"], "1");
    assert_eq!(reopened.effective(0, Some(1)).unwrap()["rPr.b"], "0");
    let section = &reopened.structure().sections[0];
    assert_eq!(section.paragraphs, 0..2);
    assert_eq!(section.columns.as_ref().unwrap().count, 2);

    // Valid on its own, this donor cannot resolve the destination's run style.
    let incomplete = dotx(&TEMPLATE_STYLES.replace("Label", "Other"));
    TemplateDocument::open(&incomplete).unwrap();
    assert_eq!(
        doc.apply(Change::Template(&incomplete)),
        Err(Error::Missing {
            kind: "style",
            id: "Label".into()
        })
    );
    assert_eq!(doc.save(), edited);
    assert!(doc.undo().unwrap());
    assert_eq!(doc.save(), switched);
    assert!(doc.undo().unwrap());
    assert_eq!(doc.save(), bytes);
    assert!(!doc.undo().unwrap());
}

// Assign sibling IDs once, before forking the decoded document.
fn merge_base() -> (Vec<Paragraph>, String) {
    let mut doc = TemplateDocument::open(&original()).unwrap();
    doc.apply(Change::Template(&dotx(TEMPLATE_STYLES))).unwrap();
    let bytes = doc.save();
    let sheet = String::from_utf8(unzip(&bytes).remove(STYLES).unwrap()).unwrap();
    let body = Document::open(&bytes).unwrap();
    let paragraphs = body
        .paragraphs()
        .expect("editable DOCX after template switch")
        .iter()
        .enumerate()
        .map(|(index, p)| Paragraph {
            id: u32::try_from(index).unwrap(),
            style_id: p.style_id().map(String::from),
            runs: p
                .runs()
                .iter()
                .enumerate()
                .map(|(index, run)| Run {
                    id: u32::try_from(index).unwrap(),
                    style_id: run.style().run_style.clone(),
                    text: run.text(),
                })
                .collect(),
            comments: Vec::new(),
        })
        .collect();
    (paragraphs, sheet)
}

fn request<'a>(
    base: &'a [Paragraph],
    left: &'a [Paragraph],
    right: &'a [Paragraph],
    styles_xml: &'a str,
) -> ReviewRequest<'a> {
    ReviewRequest {
        versions: three_way_merge::Versions { base, left, right },
        limits: MergeLimits::default(),
        styles_xml,
        mail: None,
        last_revision_ids: three_way_merge::Versions::default(),
        edits: &[],
    }
}

#[test]
fn disputed_character_style_blocks_review_but_preserves_disjoint_text_in_preview() {
    let (base, sheet) = merge_base();
    let mut left = base.clone();
    let mut right = base.clone();
    left[0].runs[0].style_id = Some("Accent".into());
    left[0].runs[0].text = "第2章 & Scope".into();
    right[0].runs[0].style_id = None;
    right[0].runs[0].text = "第1章 & Terms".into();

    let plan = three_way_merge::plan_merge(&base, &left, &right, MergeLimits::default()).unwrap();
    let run = &plan.preview()[0].runs[0];
    assert_eq!(run.text, "第2章 & Terms");
    assert_eq!(run.style_id.as_deref(), Some("Label"));
    let conflicts = plan.into_merged().unwrap_err();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].kind, ConflictKind::Style);
    assert_eq!(
        conflicts[0].target,
        ConflictTarget::Runs {
            paragraph_id: base[0].id,
            base_index: 0,
            versions: three_way_merge::Versions {
                base: &base[0].runs[..1],
                left: &left[0].runs[..1],
                right: &right[0].runs[..1],
            },
        }
    );
    assert_eq!(
        review_pipeline::process(request(&base, &left, &right, &sheet)).unwrap_err(),
        review_pipeline::Error::Conflicts(conflicts)
    );
}

const IDS: Versions = Versions {
    base: 11,
    left: 12,
    right: 13,
};

struct ReviewAccess;

impl BranchReadAuthority for ReviewAccess {
    fn can_read_all(&self, versions: Versions) -> bool {
        versions == IDS
    }
}

fn by(author: &str) -> Attribution {
    Attribution::parse(1, author, "2024-06-15T08:30:00Z").unwrap()
}

#[test]
fn imported_character_style_survives_text_merge_and_tracked_review_resolution() {
    let (base, sheet) = merge_base();
    let mut left = base.clone();
    let mut right = base.clone();
    left[0].runs[0].style_id = Some("Accent".into());
    right[0].runs[0].text = "第1章 & Terms".into();

    // The imported style is valid only with the switched sheet.
    let old_parts = unzip(&original());
    let old_sheet = std::str::from_utf8(&old_parts[STYLES]).unwrap();
    assert_eq!(
        review_pipeline::process(request(&base, &left, &right, old_sheet)).unwrap_err(),
        review_pipeline::Error::Style(Error::Missing {
            kind: "style",
            id: "Accent".into(),
        })
    );
    let output = review_pipeline::process(request(&base, &left, &right, &sheet)).unwrap();
    let run = &output.merged[0].runs[0];
    assert_eq!(run.text, "第1章 & Terms");
    assert_eq!(run.style_id.as_deref(), Some("Accent"));
    let properties = output
        .styles
        .resolve(Kind::Character, run.style_id.as_deref())
        .unwrap();
    assert_eq!(
        properties["rPr.i"],
        Property {
            value: Value::Set("1"),
            source: Some("Label")
        }
    );
    assert_eq!(
        properties["rPr.color"],
        Property {
            value: Value::Set("215480"),
            source: Some("Accent")
        }
    );

    let baseline = output.review.document();
    assert_eq!(baseline.revision_count(), 0);
    let mut first = baseline.clone();
    let mut second = baseline.clone();
    first
        .add_comment(by("Li"), "Check chapter", 0, 0, 3)
        .unwrap();
    first.track_insertion(1, 6, " days", by("Li")).unwrap();
    second
        .track_insertion(1, 6, " business days", by("Sam"))
        .unwrap();
    let mut draft = BranchMerge::compare(&ReviewAccess, IDS, baseline, &first, &second).unwrap();
    assert_eq!(draft.confirm(14), Err(MergeError::UnresolvedConflicts));
    draft.resolve(1, Resolution::KeepLeft).unwrap();
    assert_eq!(
        draft.read().unwrap()[1].resolution,
        Some(Resolution::KeepLeft)
    );
    draft.undo(1).unwrap();
    assert_eq!(draft.confirm(14), Err(MergeError::UnresolvedConflicts));
    draft.resolve(1, Resolution::KeepRight).unwrap();
    let merged = draft.confirm(14).unwrap();
    assert_eq!(merged.paragraphs.len(), 2);
    assert_eq!(merged.paragraphs[0].source, Some(Source::Left));
    let title = &merged.paragraphs[0].content;
    assert_eq!(title.accepted_text, "第1章 & Terms (draft)");
    assert_eq!(title.paragraph_properties, r#"<w:pStyle w:val="Title"/>"#);
    assert_eq!(title.runs.len(), 2);
    assert_eq!(title.runs[0].properties, r#"<w:rStyle w:val="Accent"/>"#);
    assert_eq!(title.runs[0].range, 0..11);
    assert!(title.runs[1].properties.is_empty());
    assert_eq!(title.comments.len(), 1);
    assert_eq!(title.comments[0].range, 0..3);
    assert_eq!(title.comments[0].value.attribution(), &by("Li"));
    assert_eq!(merged.paragraphs[1].source, Some(Source::Right));
    let terms = &merged.paragraphs[1].content;
    assert_eq!(terms.accepted_text, "Net 30 business days");
    assert_eq!(terms.revisions.len(), 1);
    assert_eq!(terms.revisions[0].value.attribution(), &by("Sam"));
    assert_eq!(baseline.accepted_paragraph_text(1).unwrap(), "Net 30");
}
